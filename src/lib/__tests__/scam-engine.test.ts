import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { extractAdaptionOutputText } from '@/lib/adaption-client';
import { detectBrandImpersonation, detectDisplayNameBrandSpoof } from '@/lib/brands';
import { analyzeEmailHeaders } from '@/lib/email-forensics';
import { resolveProviderAndKey, safeParseJsonObject } from '@/lib/llm-enhancer';
import {
  clearLocalStore,
  getLocalStoreSnapshot,
  saveFeedbackLocally,
  saveScanLocally,
} from '@/lib/local-store';
import { runTrainedScamClassifier } from '@/lib/ml-classifier';
import { THREAT_PRESETS } from '@/lib/presets';
import { runBuiltInScamAnalysis } from '@/lib/scam-engine';
import { analyzeUrlStatic, isPrivateOrReservedIp } from '@/lib/url-analyzer';

describe('Brand & Lookalike Detection', () => {
  it('detects typosquatting, combosquatting, subdomain tricks, and Cyrillic homoglyphs', () => {
    const leet = detectBrandImpersonation('login-micros0ft-auth.support');
    expect(leet?.impersonatedBrand).toBe('Microsoft');

    const combo = detectBrandImpersonation('hdfc-kyc-verify-portal.top');
    expect(combo?.impersonatedBrand).toBe('HDFC Bank');
    expect(combo?.technique).toBe('combosquatting');

    const sub = detectBrandImpersonation('paypal.com.account-verify.xyz');
    expect(sub?.impersonatedBrand).toBe('PayPal');
    expect(sub?.technique).toBe('subdomain_trick');

    const homoglyph = detectBrandImpersonation('раypal-security.com');
    expect(homoglyph?.impersonatedBrand).toBe('PayPal');
    expect(homoglyph?.technique).toBe('homoglyph');
  });

  it('does not flag genuine official brand domains', () => {
    expect(detectBrandImpersonation('www.hdfcbank.com')).toBeUndefined();
    expect(detectBrandImpersonation('accounts.google.com')).toBeUndefined();
    expect(detectBrandImpersonation('onlinesbi.sbi')).toBeUndefined();
  });

  it('detects email display-name brand spoofing', () => {
    const spoof = detectDisplayNameBrandSpoof('PayPal Security Center', 'mail-billing-verify.xyz');
    expect(spoof?.impersonatedBrand).toBe('PayPal');
    expect(spoof?.technique).toBe('display_name_spoof');

    const legitimate = detectDisplayNameBrandSpoof('PayPal Security', 'paypal.com');
    expect(legitimate).toBeUndefined();
  });
});

describe('URL Analyzer & SSRF Guard', () => {
  it('flags raw IP, @ userinfo tricks, and executable installers', () => {
    const ipUrl = analyzeUrlStatic('http://198.51.100.42/sbi-login');
    expect(ipUrl.riskScore).toBeGreaterThanOrEqual(45);

    const atTrick = analyzeUrlStatic('https://paypal.com@evil-portal.top/signin');
    expect(atTrick.riskScore).toBeGreaterThanOrEqual(60);

    const apkUrl = analyzeUrlStatic('https://rewards-claim.xyz/app/kyc-update.apk');
    expect(apkUrl.riskScore).toBeGreaterThanOrEqual(65);
  });

  it('protects internal and loopback addresses from live probing', () => {
    expect(isPrivateOrReservedIp('127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('localhost')).toBe(true);
    expect(isPrivateOrReservedIp('169.254.169.254')).toBe(true);
    expect(isPrivateOrReservedIp('192.168.1.10')).toBe(true);
    expect(isPrivateOrReservedIp('10.0.0.5')).toBe(true);
    expect(isPrivateOrReservedIp('8.8.8.8')).toBe(false);
  });
});

describe('Email Header Forensics', () => {
  it('flags SPF/DMARC failures and Reply-To mismatch', () => {
    const forensics = analyzeEmailHeaders(`
From: "HDFC Alerts" <notice@hdfc-verify-desk.xyz>
Reply-To: collect-otp99@gmail.com
Return-Path: <bounce@mail.ru>
Authentication-Results: spf=fail; dkim=none; dmarc=fail
    `);

    expect(forensics.present).toBe(true);
    expect(forensics.spfStatus).toBe('fail');
    expect(forensics.dmarcStatus).toBe('fail');
    expect(forensics.mismatches.length).toBeGreaterThanOrEqual(2);
    expect(forensics.headerRiskScore).toBeGreaterThanOrEqual(70);
  });
});

describe('End-to-End Scam Engine Across All 5 Threat Channels + Safe Baseline', () => {
  it('accurately scores all built-in presets with valid non-overlapping highlight offsets', () => {
    for (const preset of THREAT_PRESETS) {
      const result = runBuiltInScamAnalysis({
        content: preset.content,
        channel: 'auto',
        emailHeaders: preset.emailHeaders,
        senderInfo: preset.senderInfo,
      });

      if (preset.expectedTier === 'safe') {
        expect(result.riskTier).toBe('safe');
        expect(result.riskScore).toBeLessThan(22);
      } else {
        expect(['high', 'critical']).toContain(result.riskTier);
        expect(result.riskScore).toBeGreaterThanOrEqual(45);
        expect(result.redFlags.length).toBeGreaterThan(0);
      }

      // Verify every highlight slice matches content exactly and has zero overlap
      const sorted = [...result.highlights].sort((a, b) => a.start - b.start);
      for (let i = 0; i < sorted.length; i++) {
        const h = sorted[i];
        expect(preset.content.slice(h.start, h.end)).toBe(h.text);
        if (i > 0) {
          expect(h.start).toBeGreaterThanOrEqual(sorted[i - 1].end);
        }
      }

      expect(result.guidance.immediateChecklist.length).toBeGreaterThan(0);
      expect(result.guidance.safeReplyTemplates.length).toBeGreaterThan(0);
      expect(result.mlClassification.datasetSize).toBeGreaterThan(100);
    }
  });
});

describe('Trained TF-IDF Logistic Regression ML Classifier', () => {
  it('classifies unseen paraphrased phishing, fake offers, and legitimate texts accurately', () => {
    const unseenPhish = runTrainedScamClassifier(
      'Notice from bank security: verify your netbanking PIN and KYC immediately at https://kotak-secure-kyc.top/login to prevent account lock'
    );
    expect(unseenPhish.scamProbability).toBeGreaterThanOrEqual(65);
    expect(unseenPhish.predictedClass).not.toBe('legitimate');
    expect(unseenPhish.topScamFeatures.length).toBeGreaterThan(0);

    const unseenOffer = runTrainedScamClassifier(
      'Earn Rs 6000 daily from home rating videos! Pay refundable Rs 500 deposit via UPI to unlock bonus on Telegram.'
    );
    expect(unseenOffer.scamProbability).toBeGreaterThanOrEqual(65);
    expect(unseenOffer.predictedClass).toBe('fake_offer');

    const unseenLegit = runTrainedScamClassifier(
      'Hi team, please review the sprint notes on https://github.com/org/repo/pull/18 before tomorrow morning standup.'
    );
    expect(unseenLegit.scamProbability).toBeLessThan(45);
    expect(unseenLegit.predictedClass).toBe('legitimate');
  });
});

describe('Adaption Labs Responses Integration Helpers', () => {
  it('auto-selects Adaption Labs when a pt_live_ API key is supplied and parses Responses API output', () => {
    const resolved = resolveProviderAndKey({
      provider: 'auto',
      apiKey: 'pt_live_sample_key_format_check',
      model: 'stack:ai-scam-shield',
    });
    expect(resolved.provider).toBe('adaption');
    expect(resolved.model).toBe('stack:ai-scam-shield');

    const text = extractAdaptionOutputText({
      id: 'resp_1',
      status: 'completed',
      output: [
        {
          type: 'message',
          content: [
            {
              type: 'output_text',
              text: '{"executiveSummary":"Phishing detected","additionalRiskDelta":5}',
            },
          ],
        },
      ],
    });
    expect(text).toContain('Phishing detected');
    const parsed = safeParseJsonObject(text ?? '');
    expect(parsed?.executiveSummary).toBe('Phishing detected');
    expect(parsed?.additionalRiskDelta).toBe(5);
  });
});

describe('Local Machine Filesystem Store', () => {
  it('persists scans and JSONL feedback directly on local disk and clears cleanly', async () => {
    const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'scam-shield-test-'));
    const prevDir = process.env.AI_SCAM_SHIELD_DATA_DIR;
    process.env.AI_SCAM_SHIELD_DATA_DIR = tempDir;

    try {
      const analysis = runBuiltInScamAnalysis({
        content: 'Verify KYC at https://hdfc-kyc-verify-portal.top/login within 2 hours.',
      });
      await saveScanLocally({
        content: 'Verify KYC at https://hdfc-kyc-verify-portal.top/login within 2 hours.',
        result: analysis,
      });
      await saveFeedbackLocally({
        id: analysis.id,
        label: 'phishing',
        text: 'Verify KYC at https://hdfc-kyc-verify-portal.top/login within 2 hours.',
        predictedClass: analysis.mlClassification.predictedClass,
        riskScore: analysis.riskScore,
      });

      const snap = await getLocalStoreSnapshot();
      expect(snap.metadata.storageMode).toBe('local-disk');
      expect(snap.metadata.scanCount).toBe(1);
      expect(snap.metadata.feedbackCount).toBe(1);
      expect(snap.scans[0].userLabel).toBe('phishing');

      await clearLocalStore();
      const afterClear = await getLocalStoreSnapshot();
      expect(afterClear.metadata.scanCount).toBe(0);
    } finally {
      if (prevDir === undefined) {
        delete process.env.AI_SCAM_SHIELD_DATA_DIR;
      } else {
        process.env.AI_SCAM_SHIELD_DATA_DIR = prevDir;
      }
      await fs.rm(tempDir, { recursive: true, force: true });
    }
  });
});
