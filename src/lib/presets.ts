import type { ThreatPreset } from '@/types/scam';

export const THREAT_PRESETS: ThreatPreset[] = [
  {
    id: 'phishing-sms',
    label: 'Phishing SMS (Bank KYC)',
    channel: 'message',
    badge: 'Critical Phishing',
    expectedTier: 'critical',
    senderInfo: '+91-98712-40319 (VM-HDFCKY)',
    content:
      'URGENT ALERT: Your HDFC Bank NetBanking & UPI access will be PERMANENTLY BLOCKED within 2 hours due to incomplete PAN/KYC verification. Update immediately at https://hdfc-kyc-verify-portal.top/login?ref=9482 or share the 6-digit OTP sent to your mobile to avoid Rs. 5,000 penalty.',
    description: 'Combines artificial 2-hour urgency, brand combosquatting on a .top TLD, and OTP harvesting.',
  },
  {
    id: 'fraud-website',
    label: 'Fraudulent Website / URL',
    channel: 'website',
    badge: 'Lookalike Domain',
    expectedTier: 'critical',
    content:
      'https://login-micros0ft-auth.support/office365/verify?redirect=aHR0cDovL2V2aWwucnU=&session=98120',
    description: 'Digit-substitution typosquatting ("micros0ft"), suspicious .support TLD, and encoded redirect trap.',
  },
  {
    id: 'fake-offer',
    label: 'Fake Task / Reward Offer',
    channel: 'offer',
    badge: 'Advance-Fee Scam',
    expectedTier: 'critical',
    senderInfo: 'Telegram @HR_Amazon_Rewards_Desk',
    content:
      'Congratulations! Your number was selected for Amazon Work-From-Home Task Partner Program. Earn Rs. 4,500 to Rs. 9,000 daily just by liking YouTube videos and rating products! Limited slots left today only. Pay a refundable Rs. 999 activation fee via UPI to vip.rewards88@okaxis and message our manager on Telegram to unlock Rs. 25,000 bonus.',
    description: 'Classic task-job + advance-fee lure with unrealistic guaranteed payouts and personal UPI collection.',
  },
  {
    id: 'suspicious-email',
    label: 'Spoofed Security Email',
    channel: 'email',
    badge: 'Header Spoofing',
    expectedTier: 'critical',
    emailHeaders: `From: "PayPal Security Center" <alerts@mail-billing-verify.xyz>
Reply-To: claim-desk-99@gmail.com
Return-Path: <bounce@vps-194-22.ru>
Subject: [Action Required] Unauthorized transaction of $849.00 USD detected
Authentication-Results: spf=fail (sender IP is 185.220.101.44); dkim=none; dmarc=fail (p=NONE)`,
    content:
      'Dear Customer,\n\nWe noticed an unusual purchase of $849.00 USD from an unrecognized device in Moscow. If you did NOT authorize this payment, you must cancel it immediately within 12 hours or funds cannot be reversed.\n\nReview and cancel charge: https://paypa1-resolution-desk.xyz/case/88412\n\nFailure to verify your card details and CVV will result in temporary account limitation.\n\nRegards,\nPayPal Billing Protection Team',
    description: 'Failed SPF/DMARC, Reply-To mismatch to free Gmail, display-name spoof, and lookalike domain "paypa1".',
  },
  {
    id: 'social-engineering',
    label: 'Social Engineering (Authority / BEC)',
    channel: 'social',
    badge: 'Psychological Coercion',
    expectedTier: 'high',
    senderInfo: 'WhatsApp unknown number (+44 7911 123456) claiming to be CEO / Inspector',
    content:
      'Hi, this is urgent — I am stuck in a confidential board meeting and cannot take calls right now. Do NOT mention this to finance or anyone else in the team. I need you to process an immediate Rs. 45,000 vendor gift card / wire payment within 20 minutes and send me the voucher PINs here. I will reimburse you by evening. Also keep AnyDesk installed in case audit support needs remote access.',
    description: 'Uses authority impersonation, secrecy/isolation, artificial urgency, gift-card payment, and AnyDesk.',
  },
  {
    id: 'legit-message',
    label: 'Legitimate Bank Alert (Safe Baseline)',
    channel: 'message',
    badge: 'Low Risk Baseline',
    expectedTier: 'safe',
    senderInfo: 'Official Notification',
    content:
      'Info: Your monthly account statement for April is now ready. For your security, we never call or send links asking for your PIN, password, or OTP. To view your statement, log in directly through the official website https://www.hdfcbank.com or the official mobile app.',
    description: 'Tests false-positive calibration: official domain, zero urgency/coercion, and explicit anti-OTP warning.',
  },
];
