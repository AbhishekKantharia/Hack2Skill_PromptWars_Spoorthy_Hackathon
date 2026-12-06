import fs from 'node:fs';
import path from 'node:path';

/**
 * Real TF-IDF + L2-Regularized One-vs-Rest Logistic Regression trainer
 * for multi-channel digital scam classification.
 *
 * Outputs a trained model artifact (`src/lib/scam-model-artifact.json`) with
 * vocabulary, IDF weights, class logistic weights/biases, and held-out validation metrics.
 */

const CLASSES = [
  'legitimate',
  'phishing',
  'fake_offer',
  'social_engineering',
  'fraudulent_url',
];

/** @type {Array<{ label: string; text: string }>} */
const DATASET = [
  // === LEGITIMATE (45 samples) ===
  { label: 'legitimate', text: 'Your monthly bank statement for March is ready. Log in via the official mobile app or https://www.hdfcbank.com. We never ask for your PIN, password, or OTP.' },
  { label: 'legitimate', text: 'Info: INR 1,250.00 debited from A/C XX4821 on 06-12-26 at Coffee House. If not done by you, call the number printed on the back of your debit card.' },
  { label: 'legitimate', text: 'Dear customer, your OTP for login is 482910. Never share this OTP with anyone including bank employees or customer care.' },
  { label: 'legitimate', text: 'Hi team, please review the Q4 engineering roadmap document on Google Drive before Thursday afternoon standup: https://docs.google.com/document/d/roadmap-q4' },
  { label: 'legitimate', text: 'Your Amazon order #402-8819201 has shipped and will arrive tomorrow by 8 PM. Track your package directly inside Your Orders on https://www.amazon.in.' },
  { label: 'legitimate', text: 'GitHub security alert: You added a new SSH key to your account AbhishekKantharia. Review keys at https://github.com/settings/keys if unexpected.' },
  { label: 'legitimate', text: 'Appointment reminder: Dental checkup scheduled for Tuesday at 10:30 AM at Apollo Clinic Jubilee Hills. Reply HELP for clinic address.' },
  { label: 'legitimate', text: 'Thank you for paying your electricity bill of Rs. 1,420 via Bharat BillPay. Transaction reference BBPS99182041 is complete.' },
  { label: 'legitimate', text: 'Your flight AI-504 from Hyderabad to Bengaluru departs on time at 18:15 from Gate 14. Web check-in is open on https://www.airindia.com.' },
  { label: 'legitimate', text: 'Hello Priya, sharing the meeting notes and slides from today lecture on distributed systems. Let me know if you need clarifications.' },
  { label: 'legitimate', text: 'From: "GitHub" <noreply@github.com>\nSubject: [GitHub] Pull request #42 merged\nAuthentication-Results: spf=pass; dkim=pass; dmarc=pass\nPull request #42 has been merged into main.' },
  { label: 'legitimate', text: 'From: "Google Calendar" <calendar-notification@google.com>\nSubject: Reminder: Project Sync at 4 PM\nAuthentication-Results: spf=pass; dkim=pass; dmarc=pass\nJoin using your regular calendar link.' },
  { label: 'legitimate', text: 'Your Flipkart delivery partner will reach your address today. Share the 4-digit delivery PIN only at the doorstep when receiving the package.' },
  { label: 'legitimate', text: 'SBI Card Alert: Your credit card statement total due is Rs. 8,450.00 due by 22 Dec. Pay securely through the official SBI Card app.' },
  { label: 'legitimate', text: 'Monthly SIP of Rs. 5,000 in Nifty 50 Index Fund was processed successfully. View portfolio in your registered demat app.' },
  { label: 'legitimate', text: 'Hey, are we still meeting at the library at 3 PM to work on the hackathon presentation deck?' },
  { label: 'legitimate', text: 'Please find attached the approved syllabus PDF for semester 6 cybersecurity lab. Contact the department office during working hours for doubts.' },
  { label: 'legitimate', text: 'Paytm notification: You paid Rs. 180 to Metro Rail Ticket Counter via UPI. Check passbook in the Paytm app for receipt.' },
  { label: 'legitimate', text: 'Microsoft 365 digest: You have 3 unread comments in Architecture_Review.docx. Open Microsoft Teams or https://office.com to view.' },
  { label: 'legitimate', text: 'Netflix: A new device signed in from Chrome on Windows in Hyderabad. If this was you, no action is needed.' },
  { label: 'legitimate', text: 'Reminder: Library book Data Mining Concepts is due in 3 days. Renew online through the university portal.' },
  { label: 'legitimate', text: 'ICICI Bank: Your FD of Rs. 50,000 has matured and proceeds have been credited to your linked savings account.' },
  { label: 'legitimate', text: 'https://www.paypal.com/myaccount/summary' },
  { label: 'legitimate', text: 'https://accounts.google.com/ServiceLogin' },
  { label: 'legitimate', text: 'https://www.onlinesbi.sbi/personal/index.html' },
  { label: 'legitimate', text: 'https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API' },
  { label: 'legitimate', text: 'https://nextjs.org/docs/app/building-your-application' },
  { label: 'legitimate', text: 'Zomato order delivered! Hope you enjoyed your meal. Rate your delivery inside the Zomato app.' },
  { label: 'legitimate', text: 'Your Income Tax Return for AY 2026-27 has been e-verified. Download acknowledgment from https://www.incometax.gov.in.' },
  { label: 'legitimate', text: 'Reminder from HR: Annual wellness checkup slots are open on the internal intranet portal until Friday evening.' },
  { label: 'legitimate', text: 'Zoom meeting link for Monday design review: https://zoom.us/j/98412039412. Passcode was sent via internal Slack.' },
  { label: 'legitimate', text: 'Your Aadhaar update request URN 1928-4410-8821 is under standard verification. Check status at https://myaadhaar.uidai.gov.in.' },
  { label: 'legitimate', text: 'Airtel: 80% of your daily 2GB data quota is used. Manage plan anytime in the Airtel Thanks app.' },
  { label: 'legitimate', text: 'Can you push the updated API schema to the dev branch before lunch so frontend integration can start?' },
  { label: 'legitimate', text: 'Welcome to Stripe! Your test environment API keys are ready in the developer dashboard at https://dashboard.stripe.com.' },
  { label: 'legitimate', text: 'Your BlueDart shipment 774192831 is out for delivery. Track securely on https://www.bluedart.com.' },

  // === PHISHING (40 samples) ===
  { label: 'phishing', text: 'URGENT: Your HDFC Bank NetBanking & UPI access will be PERMANENTLY BLOCKED within 2 hours due to incomplete KYC. Update at https://hdfc-kyc-verify-portal.top/login or share 6-digit OTP.' },
  { label: 'phishing', text: 'Dear Customer, your SBI YONO account has been temporarily suspended today. Complete PAN update immediately at http://sbi-online-kyc-alert.xyz/verify to avoid penalty.' },
  { label: 'phishing', text: 'PayPal Alert: Unauthorized purchase of $849.00 USD detected. Cancel charge within 12 hours at https://paypa1-resolution-desk.xyz/case/88412 and verify your card CVV.' },
  { label: 'phishing', text: 'From: "PayPal Security" <alerts@mail-billing-verify.xyz>\nReply-To: claim99@gmail.com\nAuthentication-Results: spf=fail; dkim=none; dmarc=fail\nYour account is limited. Confirm password and CVV immediately.' },
  { label: 'phishing', text: 'Microsoft 365 Security: Your corporate email password expires in 3 hours. Keep same password at https://login-micros0ft-auth.support/office365/verify?session=9812.' },
  { label: 'phishing', text: 'Apple ID Locked: Unusual sign-in from unknown device. Verify your Apple ID and billing card details immediately at https://appleid-support-unlock.top/signin.' },
  { label: 'phishing', text: 'India Post Customs Notice: Your parcel cannot be delivered due to incomplete address and unpaid Rs. 45 customs duty. Update card details at https://indiapost-parcel-track.click/pay.' },
  { label: 'phishing', text: 'Electricity Warning: Your power connection will be disconnected tonight at 9:30 PM because previous bill failed to update. Call officer and pay via https://powerbill-update-now.xyz.' },
  { label: 'phishing', text: 'Airtel KYC Alert: Your SIM card will be deactivated within 24 hours. Click http://airtel-ekyc-portal.top and enter OTP to prevent disconnection.' },
  { label: 'phishing', text: 'Netflix Billing Failed: Update your payment card and CVV within 12 hours or your membership will be cancelled: https://netflix-billing-renew.icu/login.' },
  { label: 'phishing', text: 'Income Tax Refund Alert: You are approved for Rs. 18,450 tax refund. Submit bank account, debit card PIN, and OTP at https://efiling-tax-refund.cfd/claim.' },
  { label: 'phishing', text: 'MetaMask Security Warning: Your wallet faces synchronization suspension. Enter your 12-word seed phrase recovery words immediately at https://metamask-wallet-sync.xyz.' },
  { label: 'phishing', text: 'From: "ICICI Bank Care" <support@icici-alert-portal.work>\nReply-To: helpdesk.verify2026@gmail.com\nAuthentication-Results: spf=fail; dmarc=fail\nClick to confirm ATM PIN and avoid Rs. 5,000 fine.' },
  { label: 'phishing', text: 'Binance Risk Control: Withdrawals disabled due to unverified IP. Re-verify 2FA backup key and password now at https://binance-auth-verify.link/security.' },
  { label: 'phishing', text: 'FedEx Express: Package held at customs clearance. Pay $3.99 clearance fee with credit card at https://fedex-customs-clearance.sbs/track.' },
  { label: 'phishing', text: 'WhatsApp Verification Alert: Your account was requested on another phone. Share the 6-digit SMS verification code immediately to avoid account deletion.' },
  { label: 'phishing', text: 'Google Account Critical Alert: Someone knows your password. Secure your account immediately at http://accounts-google-security-check.xyz/recover.' },
  { label: 'phishing', text: 'Axis Bank Reward Expiry: 8,950 reward points worth Rs. 4,200 expire tonight! Redeem now by entering netbanking ID, password, and OTP at https://axis-rewards-claim.top.' },
  { label: 'phishing', text: 'EPFO Member Portal: Your PF KYC is rejected. Re-submit Aadhaar and bank OTP within 6 hours at https://epfindia-kyc-update.live/portal.' },
  { label: 'phishing', text: 'Chase Fraud Alert: Did you spend $1,240 at BestBuy? Reply or verify immediately at https://chase-fraud-resolution.com.verify-client.xyz/login.' },
  { label: 'phishing', text: 'Your Paytm wallet will be permanently frozen today unless you complete instant Aadhaar re-KYC at https://paytm-kyc-instant.cyou/verify.' },
  { label: 'phishing', text: 'DHL Delivery Exception: Download the shipping label attachment or APK to reschedule delivery: https://dhl-express-parcel.top/download/label.apk.' },
  { label: 'phishing', text: 'Amazon Prime Security: Unusual order placed on your account. Cancel unauthorized charge by confirming card number and CVV at https://arnazon-support-order.xyz.' },
  { label: 'phishing', text: 'DocuSign Notification: HR shared a confidential salary revision document. Sign in with your corporate Microsoft password at https://docusign-hr-portal.work/auth.' },
  { label: 'phishing', text: 'Bank of America: Your online access is locked. Confirm SSN, ATM PIN, and login credentials immediately at https://bofa-secure-unlock.rest/signin.' },
  { label: 'phishing', text: 'Coinbase Vault Alert: Unauthorized API key added. Lock your funds by importing your recovery phrase at https://coinbase-vault-protect.top.' },
  { label: 'phishing', text: 'Your PhonePe UPI ID has been flagged for suspicious activity. Verify UPI PIN inside this form within 1 hour: https://phonepe-merchant-verify.buzz.' },
  { label: 'phishing', text: 'From: "Adobe Sign" <notify@adobe-doc-viewer.shop>\nReply-To: doc.collector88@yahoo.com\nAuthentication-Results: spf=softfail; dkim=none\nClick to view encrypted invoice and enter email password.' },
  { label: 'phishing', text: 'Urgent Kotak Bank notice: PAN card missing from savings account. Submit customer ID and OTP within 2 hours or face Rs. 2,500 penalty.' },
  { label: 'phishing', text: 'Instagram Copyright Violation: Your page will be permanently deleted in 24 hours. Submit appeal and password at https://instagram-help-appeal.cam.' },
  { label: 'phishing', text: 'Discord Nitro Security: Confirm your login token and password before session termination at https://dlscord-app-verify.xyz/auth.' },
  { label: 'phishing', text: 'USPS Redelivery Notice: Address missing house number. Confirm delivery card details at https://usps-redelivery-fee.click.' },
  { label: 'phishing', text: 'Stripe Payout Hold: Your merchant settlement is paused. Re-authenticate bank details immediately at https://stripe-payout-verify.live.' },
  { label: 'phishing', text: 'Ledger Live Critical Update: Firmware patch required to prevent asset loss. Enter 24-word recovery mnemonic at https://ledger-live-firmware.top.' },
  { label: 'phishing', text: 'Jio Fiber Notice: Account suspended due to KYC mismatch. Click http://myjio-kyc-renew.xyz and share OTP with agent.' },
  { label: 'phishing', text: 'hsbc-online-security.top urgent notice: verify card number, expiry, and CVV within 30 minutes to prevent card freeze.' },

  // === FAKE OFFER / JOB / TASK / PRIZE / CRYPTO SCAM (36 samples) ===
  { label: 'fake_offer', text: 'Congratulations! Your number was selected for Amazon Work-From-Home Task Partner Program. Earn Rs. 4,500 to Rs. 9,000 daily liking YouTube videos! Pay refundable Rs. 999 activation fee via UPI to vip.rewards88@okaxis.' },
  { label: 'fake_offer', text: 'You are today lucky winner of an iPhone 16 Pro Max and Rs. 50,000 Flipkart cashback! Claim prize before timer expires by paying Rs. 499 delivery registration fee.' },
  { label: 'fake_offer', text: 'Part-time online job offer: Earn $300 to $800 per day rating Google Maps hotels from home. No experience needed. Message our Telegram mentor @HR_Task_Desk today only!' },
  { label: 'fake_offer', text: 'VIP Crypto Trading Group: Guaranteed 10x returns in 48 hours with zero risk! Deposit minimum 200 USDT to unlock guaranteed daily profit payouts.' },
  { label: 'fake_offer', text: 'Congratulations! You won Rs. 25,00,000 in KBC Jio Lucky Draw 2026! Contact WhatsApp lottery manager and send Rs. 3,500 processing fee to release prize.' },
  { label: 'fake_offer', text: 'Double your Bitcoin or USDT within 24 hours! Official Elon Musk giveaway: send 0.05 BTC to receive 0.10 BTC back instantly. Limited slots remaining!' },
  { label: 'fake_offer', text: 'Amazon Hiring Remote Product Testers: Earn Rs. 3,000 daily working 30 minutes on WhatsApp. Pay Rs. 500 refundable security deposit to activate task account.' },
  { label: 'fake_offer', text: 'Unclaimed Cashback Reward: Rs. 7,500 waiting in your GPay wallet! Scan the attached QR code and enter your UPI PIN to receive instant credit.' },
  { label: 'fake_offer', text: 'Special Festive Offer: Brand new MacBook Pro for Rs. 4,999! Only 2 units left. Pay via UPI to flashdeals.store@ybl immediately before offer closes.' },
  { label: 'fake_offer', text: 'Join our VIP Stock Tips Telegram channel for guaranteed 40% weekly returns risk-free trading. Registration fee Rs. 2,000 via UPI.' },
  { label: 'fake_offer', text: 'Flipkart Big Billion Lucky Winner! Your mobile number won a Hero Splendor bike or Rs. 85,000 cash. Pay GST clearance fee Rs. 1,999 to claim.' },
  { label: 'fake_offer', text: 'Work from home data entry job: Earn Rs. 35,000 weekly typing simple forms. Mandatory Rs. 1,200 registration fee refunded with first salary.' },
  { label: 'fake_offer', text: 'You have been pre-approved for an instant Rs. 5,00,000 personal loan at 0% interest with zero documents. Pay Rs. 1,500 file processing fee today only.' },
  { label: 'fake_offer', text: 'Prepaid Task #4 unlocked! Deposit Rs. 5,000 merchant order fee to earn Rs. 6,800 commission within 15 minutes. Message @TaskAdmin_Official on Telegram.' },
  { label: 'fake_offer', text: 'Free 5G Unlimited Recharge for 1 year celebrating Jio Anniversary! Claim bonus at https://jio-free-gift-claim.xyz and share with 10 WhatsApp groups.' },
  { label: 'fake_offer', text: 'Instagram Influencer Collaboration: Earn $500 per post! Pay $45 international shipping clearance for your free sample kit today.' },
  { label: 'fake_offer', text: 'Congratulations! Your Visa card earned a $1,000 Walmart gift voucher. Pay $9.95 shipping activation fee within 10 minutes to claim.' },
  { label: 'fake_offer', text: 'Secret AI Arbitrage Bot yields guaranteed 8% daily passive income risk-free! Join Telegram @CryptoProfitVipBot and deposit minimum $100.' },
  { label: 'fake_offer', text: 'Myntra Lucky Spin Winner: You unlocked a Rs. 15,000 shopping voucher! Complete Rs. 199 verification payment to unlock bonus.' },
  { label: 'fake_offer', text: 'Airline Mystery Box Offer: Win international business class tickets for $2! Limited slots today only—enter card details now.' },
  { label: 'fake_offer', text: 'Earn Rs. 2,500/hour subscribing to YouTube channels! Contact WhatsApp HR desk and pay Rs. 300 onboarding deposit to start.' },
  { label: 'fake_offer', text: 'Government Solar Subsidy Lottery: Congratulations, your household won free rooftop solar worth Rs. 1,50,000. Pay Rs. 2,499 inspection fee via UPI.' },
  { label: 'fake_offer', text: 'Binance Airdrop Giveaway: Claim 2,500 USDT reward before countdown ends! Connect wallet and pay small gas activation fee.' },
  { label: 'fake_offer', text: 'Urgent Job Placement: Guaranteed IT software engineer offer letter at TCS/Infosys without interview. Pay Rs. 15,000 training bond refundable after joining.' },
  { label: 'fake_offer', text: 'OLX Buyer Offer: I am army officer transferring Rs. 25,000 right now. Scan this QR code and enter your UPI PIN to receive payment into your bank.' },
  { label: 'fake_offer', text: 'Unlock Rs. 12,000 PhonePe reward! Simply enter UPI PIN to accept merchant cashback transfer from rewards.claim@ibl.' },
  { label: 'fake_offer', text: 'Zomato Partner Bonus: Congratulations! Complete 3 prepaid restaurant ratings and pay Rs. 1,000 deposit to withdraw Rs. 3,400 daily.' },
  { label: 'fake_offer', text: 'Guaranteed scholarship grant of $10,000 selected for your email! Send $75 administrative processing fee via gift card or wire today.' },
  { label: 'fake_offer', text: 'Exclusive IPO Allotment Quota: Guaranteed 300% listing gain! Transfer Rs. 25,000 to our VIP institutional pool account before 3 PM.' },
  { label: 'fake_offer', text: 'Earn $1,200 weekly assembling pens at home! Send $60 refundable starter kit deposit via CashApp or Zelle immediately.' },

  // === SOCIAL ENGINEERING / BEC / EXTORTION / DIGITAL ARREST / REMOTE ACCESS (36 samples) ===
  { label: 'social_engineering', text: 'Hi, this is urgent — I am stuck in a confidential board meeting and cannot take calls right now. Do NOT mention this to finance. Buy Rs. 45,000 Apple gift cards within 20 minutes and send voucher PINs here. Keep AnyDesk installed.' },
  { label: 'social_engineering', text: 'CBI / Mumbai Cyber Crime Notice: A parcel containing drugs and fake passports was seized under your Aadhaar number. You are under Digital Arrest. Stay on Skype video call continuously, do not tell family, and transfer Rs. 1,50,000 for RBI verification.' },
  { label: 'social_engineering', text: 'Hello, I am Inspector Sharma from TRAI Enforcement Cell. Your mobile number is linked to illegal money laundering. A non-bailable arrest warrant is issued. Do not disconnect this call or inform anyone until clearance deposit is verified.' },
  { label: 'social_engineering', text: 'Hey, this is the CEO texting from my personal number because I lost my work phone. Need you to process an urgent confidential wire transfer to a new vendor today before 4 PM. Do not loop in accounting until I call tonight.' },
  { label: 'social_engineering', text: 'Microsoft Windows Defender Support Alert: Your computer is infected with Trojan spyware and your bank accounts are being hacked! Download TeamViewer QuickSupport immediately and read the 9-digit session ID to our certified technician.' },
  { label: 'social_engineering', text: 'Hi sweetie, my offshore oil rig contract got frozen and customs detained my equipment. Please keep this secret between us and send $2,000 via Bitcoin or Steam gift cards so I can fly home to see you tomorrow.' },
  { label: 'social_engineering', text: 'Urgent HR Request: Updating direct deposit payroll details before Friday salary run. Please reply directly with my updated bank routing and account number, and keep this confidential.' },
  { label: 'social_engineering', text: 'FedEx / Customs Officer speaking: Illegal narcotics found in shipment addressed to you. Transfer refundable security bond immediately to avoid police raid at your home within 2 hours.' },
  { label: 'social_engineering', text: 'Hi dad, my phone fell in water and broke so I am texting from a friend number. Need Rs. 18,500 urgently to pay hostel fine within 30 minutes, please do not call this number because speaker is broken.' },
  { label: 'social_engineering', text: 'IT Helpdesk Audit: Please install AnyDesk or RustDesk right now so audit support can verify your MFA token and fix your blocked Outlook email.' },
  { label: 'social_engineering', text: 'This is the Managing Director. I need a discreet favor before our acquisition announcement. Purchase 10 Amazon gift cards of $100 each, scratch the back, and email photos directly to me. Strictly confidential.' },
  { label: 'social_engineering', text: 'Enforcement Directorate Warning: Your PAN card is implicated in a hawala case. Join our WhatsApp video court hearing now, do not tell anyone, and move savings to our safe government RBI verification account.' },
  { label: 'social_engineering', text: 'Hey, I accidentally sent a 6-digit verification code to your phone by mistake instead of mine. Can you forward that SMS code to me right away? Urgent!' },
  { label: 'social_engineering', text: 'Customer Care Escalation: To process your refund of Rs. 4,999, please download QuickSupport TeamViewer from Play Store and share your 9-digit code while keeping mobile banking open.' },
  { label: 'social_engineering', text: 'URGENT POLICE SUMMONS: Cyber Cell found obscene browsing activity on your IP address. Pay Rs. 25,000 settlement penalty within 1 hour to prevent arrest warrant broadcast to your contacts.' },
  { label: 'social_engineering', text: 'Hi, I am stranded at London Heathrow airport after my wallet was stolen! Please wire $850 via Western Union right now and don’t tell mom so she doesn’t panic.' },
  { label: 'social_engineering', text: 'Bank Fraud Department calling: Hackers are draining your account right now! Install UltraViewer immediately and transfer your balance to our safe RBI protection vault account to safeguard funds.' },
  { label: 'social_engineering', text: 'Confidential Finance Directive: Please bypass standard dual-approval for today vendor invoice #9941 and send wire transfer immediately. Confirm only to this private Gmail address.' },
  { label: 'social_engineering', text: 'Your friend account needs votes to win an ambassador contest! Send me the recovery link SMS sent to your phone so I can verify your vote.' },
  { label: 'social_engineering', text: 'Customs Clearance Officer: Your gift box from UK containing iPhone and gold watch arrived. Do not mention to anyone; pay Rs. 18,000 anti-money laundering clearance fee now.' },
  { label: 'social_engineering', text: 'Boss here — in a client lunch and cannot talk. Reply quickly if you are at your desk, I need urgent Google Play gift card codes for client appreciation.' },
  { label: 'social_engineering', text: 'Tax Audit Officer: An arrest warrant has been issued for unpaid GST penalty. Stay on call and install AnyDesk so we can verify your bank balance.' },
  { label: 'social_engineering', text: 'Hi, I accidentally transferred Rs. 10,000 to your UPI instead of Rs. 1,000! My mother is in hospital, please scan my QR code or send Rs. 9,000 back immediately without waiting.' },
  { label: 'social_engineering', text: 'Security Audit Team: Share your corporate VPN password and Duo push approval right now because we are migrating server certificates during maintenance.' },
  { label: 'social_engineering', text: 'Narcotics Control Bureau: Your Aadhaar was used to ship MDMA. You must remain under digital arrest on video call and show your bank balances for verification.' },

  // === FRAUDULENT / DECEPTIVE URLS (30 samples) ===
  { label: 'fraudulent_url', text: 'https://login-micros0ft-auth.support/office365/verify?redirect=aHR0cDovL2V2aWwucnU=&session=98120' },
  { label: 'fraudulent_url', text: 'https://hdfc-kyc-verify-portal.top/netbanking/login?ref=9482' },
  { label: 'fraudulent_url', text: 'https://paypa1-resolution-desk.xyz/case/88412/confirm-card' },
  { label: 'fraudulent_url', text: 'http://198.51.100.42/sbi-netbanking/kyc-update.php' },
  { label: 'fraudulent_url', text: 'https://paypal.com.account-security-verify.top/signin' },
  { label: 'fraudulent_url', text: 'https://www.amazon.in@rewards-claim-portal.xyz/gift' },
  { label: 'fraudulent_url', text: 'https://sbi.co.in.yono-kyc-unlock.work/auth/otp' },
  { label: 'fraudulent_url', text: 'https://xn--pypal-4ve.com/login/verify-billing' },
  { label: 'fraudulent_url', text: 'https://appleid-icloud-recovery.icu/unlock?next=http://evil.ru' },
  { label: 'fraudulent_url', text: 'http://airtel-5g-sim-kyc.click/verify/otp' },
  { label: 'fraudulent_url', text: 'https://metamask-wallet-connect.cfd/restore-seed' },
  { label: 'fraudulent_url', text: 'https://dhl-parcel-customs.shop/track/payment.apk' },
  { label: 'fraudulent_url', text: 'https://netflix-billing-update.live/account/card' },
  { label: 'fraudulent_url', text: 'https://accounts-google-verify.rest/ServiceLogin/password' },
  { label: 'fraudulent_url', text: 'https://icici-reward-points-redeem.buzz/login.html' },
  { label: 'fraudulent_url', text: 'http://185.220.101.44:8080/office365/auth/login' },
  { label: 'fraudulent_url', text: 'https://paytm-kyc-agent-support.cyou/download/QuickSupport.apk' },
  { label: 'fraudulent_url', text: 'https://binance-vip-airdrop.sbs/claim-usdt?wallet=connect' },
  { label: 'fraudulent_url', text: 'https://incometax-efiling-refund.tk/submit-bank-pin' },
  { label: 'fraudulent_url', text: 'https://chase.com.secure-verify-session.link/auth' },
  { label: 'fraudulent_url', text: 'https://flipkart-lucky-winner-claim.vip/prize?redirect=aHR0cHM6Ly9ldmlsLnh5eg==' },
  { label: 'fraudulent_url', text: 'https://whatsapp-web-backup-sync.online/scan-qr' },
  { label: 'fraudulent_url', text: 'https://docusign-invoice-viewer.work/download/invoice.exe' },
  { label: 'fraudulent_url', text: 'https://instagram-verified-badge-apply.cam/login' },
  { label: 'fraudulent_url', text: 'https://phonepe-cashback-unlock.loan/upi-pin' },
  { label: 'fraudulent_url', text: 'https://fedex-clearance-fee.fit/checkout/cvv' },
  { label: 'fraudulent_url', text: 'https://arnazon-prime-billing.xyz/update-card' },
  { label: 'fraudulent_url', text: 'https://kotak-pan-kyc-portal.top/verify' },
];

function extractFeatures(rawText) {
  const text = rawText.toLowerCase();
  /** @type {Map<string, number>} */
  const counts = new Map();
  const bump = (feat, weight = 1) => {
    counts.set(feat, (counts.get(feat) ?? 0) + weight);
  };

  // Word unigrams and bigrams
  const words = text
    .replace(/https?:\/\//g, ' url_scheme ')
    .replace(/[^a-z0-9_@.]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter((w) => w.length >= 2 && w.length <= 40);

  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    bump(`w:${w}`, 1);
    if (i < words.length - 1) {
      bump(`b:${w}_${words[i + 1]}`, 1);
    }

    // Character n-grams for domain/URL-like tokens and obfuscated words
    if (w.includes('.') || w.includes('@') || /\d/.test(w) || w.length >= 7) {
      const padded = `^${w}$`;
      for (let n = 3; n <= 4; n++) {
        for (let k = 0; k <= padded.length - n; k++) {
          bump(`c:${padded.slice(k, k + n)}`, 0.6);
        }
      }
    }
  }

  // URL TLD / structural markers
  const tlds = text.match(/\.(top|xyz|tk|ml|ga|cf|gq|work|click|link|zip|cfd|rest|shop|support|live|icu|vip|cam|loan|buzz|fit|sbs|cyou|ru|apk|exe)\b/g);
  if (tlds) {
    for (const t of tlds) bump(`tld:${t}`, 2);
  }
  if (/https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(text)) bump('struct:ip_url', 2.5);
  if (/https?:\/\/[^/\s]+@/.test(text)) bump('struct:at_userinfo', 2.5);
  if (/xn--/.test(text)) bump('struct:punycode', 2.5);
  if (/redirect=|aHR0c/i.test(rawText)) bump('struct:redirect_param', 2);
  if (/spf=fail|dmarc=fail|spf=softfail/.test(text)) bump('struct:auth_fail', 2.5);
  if (/spf=pass[\s\S]*dkim=pass[\s\S]*dmarc=pass/.test(text)) bump('struct:auth_pass', 2.5);

  return counts;
}

function deterministicShuffle(arr, seed = 20261206) {
  const copy = [...arr];
  let state = seed;
  for (let i = copy.length - 1; i > 0; i--) {
    state = (state * 1664525 + 1013904223) >>> 0;
    const j = state % (i + 1);
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

function buildVocabularyAndIdf(trainSamples) {
  const docFreq = new Map();
  const parsed = trainSamples.map((s) => {
    const feats = extractFeatures(s.text);
    for (const k of feats.keys()) {
      docFreq.set(k, (docFreq.get(k) ?? 0) + 1);
    }
    return { label: s.label, feats };
  });

  // Keep features seen in >= 2 documents OR structural/tld markers
  const vocab = [];
  const idf = [];
  const N = trainSamples.length;

  for (const [feat, df] of docFreq.entries()) {
    if (df >= 2 || feat.startsWith('struct:') || feat.startsWith('tld:')) {
      vocab.push(feat);
      idf.push(Math.log((N + 1) / (df + 1)) + 1);
    }
  }

  const featIndex = new Map(vocab.map((f, idx) => [f, idx]));
  return { vocab, idf, featIndex, parsed };
}

function vectorize(feats, featIndex, idf) {
  const vec = new Map();
  let normSq = 0;
  for (const [f, tf] of feats.entries()) {
    const idx = featIndex.get(f);
    if (idx === undefined) continue;
    const val = (1 + Math.log(tf)) * idf[idx];
    vec.set(idx, val);
    normSq += val * val;
  }
  const norm = Math.sqrt(normSq) || 1;
  for (const [idx, val] of vec.entries()) {
    vec.set(idx, val / norm);
  }
  return vec;
}

function sigmoid(z) {
  if (z >= 0) {
    return 1 / (1 + Math.exp(-z));
  }
  const ez = Math.exp(z);
  return ez / (1 + ez);
}

function trainOneVsRestLogistic(parsedVectors, vocabSize, targetClass, epochs = 380, lr = 1.2, l2 = 0.0004) {
  const weights = new Float64Array(vocabSize);
  let bias = 0;
  const n = parsedVectors.length;

  for (let epoch = 0; epoch < epochs; epoch++) {
    const gradW = new Float64Array(vocabSize);
    let gradB = 0;

    for (const item of parsedVectors) {
      const y = item.label === targetClass ? 1 : 0;
      let z = bias;
      for (const [idx, val] of item.vec.entries()) {
        z += weights[idx] * val;
      }
      const p = sigmoid(z);
      const err = p - y;
      gradB += err;
      for (const [idx, val] of item.vec.entries()) {
        gradW[idx] += err * val;
      }
    }

    bias -= (lr * gradB) / n;
    for (let i = 0; i < vocabSize; i++) {
      const reg = l2 * weights[i];
      weights[i] -= lr * (gradW[i] / n + reg);
    }
  }

  return { weights: Array.from(weights, (v) => Number(v.toFixed(5))), bias: Number(bias.toFixed(5)) };
}

function predictFromModels(vec, models) {
  const rawProbs = {};
  let sum = 0;
  for (const cls of CLASSES) {
    const m = models[cls];
    let z = m.bias;
    for (const [idx, val] of vec.entries()) {
      z += m.weights[idx] * val;
    }
    const p = sigmoid(z);
    rawProbs[cls] = p;
    sum += p;
  }
  const normalized = {};
  let bestClass = CLASSES[0];
  let bestProb = -1;
  for (const cls of CLASSES) {
    const np = sum > 0 ? rawProbs[cls] / sum : 1 / CLASSES.length;
    normalized[cls] = np;
    if (np > bestProb) {
      bestProb = np;
      bestClass = cls;
    }
  }
  return { predictedClass: bestClass, probs: normalized, rawProbs };
}

function loadLocalFeedbackDataset() {
  const feedbackPath = path.resolve(process.cwd(), 'data', 'feedback.jsonl');
  if (!fs.existsSync(feedbackPath)) return [];
  const raw = fs.readFileSync(feedbackPath, 'utf8');
  const rows = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed);
      if (
        parsed &&
        CLASSES.includes(parsed.label) &&
        typeof parsed.text === 'string' &&
        parsed.text.trim().length > 5
      ) {
        rows.push({ label: parsed.label, text: parsed.text.trim() });
      }
    } catch {
      // Skip malformed line
    }
  }
  return rows;
}

function main() {
  const localFeedback = loadLocalFeedbackDataset();
  const combinedDataset = [...DATASET, ...localFeedback];
  const shuffled = deterministicShuffle(combinedDataset);
  const splitIdx = Math.floor(shuffled.length * 0.8);
  const trainSet = shuffled.slice(0, splitIdx);
  const valSet = shuffled.slice(splitIdx);

  // 1. Evaluate on held-out 20% split
  const valVocab = buildVocabularyAndIdf(trainSet);
  const trainVectors = valVocab.parsed.map((p) => ({
    label: p.label,
    vec: vectorize(p.feats, valVocab.featIndex, valVocab.idf),
  }));

  const valModels = {};
  for (const cls of CLASSES) {
    valModels[cls] = trainOneVsRestLogistic(trainVectors, valVocab.vocab.length, cls);
  }

  let correct = 0;
  let binaryTp = 0;
  let binaryFp = 0;
  let binaryFn = 0;

  for (const sample of valSet) {
    const vec = vectorize(extractFeatures(sample.text), valVocab.featIndex, valVocab.idf);
    const pred = predictFromModels(vec, valModels);
    if (pred.predictedClass === sample.label) correct++;

    const actualScam = sample.label !== 'legitimate';
    const predScam = pred.predictedClass !== 'legitimate';
    if (actualScam && predScam) binaryTp++;
    else if (!actualScam && predScam) binaryFp++;
    else if (actualScam && !predScam) binaryFn++;
  }

  const valAccuracy = Number((correct / valSet.length).toFixed(4));
  const precision = binaryTp / Math.max(1, binaryTp + binaryFp);
  const recall = binaryTp / Math.max(1, binaryTp + binaryFn);
  const binaryF1 = Number(((2 * precision * recall) / Math.max(1e-9, precision + recall)).toFixed(4));

  // 2. Train final production artifact on full labeled dataset (base + local machine feedback)
  const full = buildVocabularyAndIdf(combinedDataset);
  const fullVectors = full.parsed.map((p) => ({
    label: p.label,
    vec: vectorize(p.feats, full.featIndex, full.idf),
  }));

  const fullModels = {};
  for (const cls of CLASSES) {
    fullModels[cls] = trainOneVsRestLogistic(fullVectors, full.vocab.length, cls);
  }

  const artifact = {
    modelType: 'TF-IDF + L2-Regularized One-vs-Rest Logistic Regression',
    trainedAt: new Date().toISOString(),
    datasetSize: combinedDataset.length,
    localFeedbackSamplesUsed: localFeedback.length,
    validationSplitSize: valSet.length,
    metrics: {
      heldOutMultiClassAccuracy: valAccuracy,
      heldOutBinaryScamPrecision: Number(precision.toFixed(4)),
      heldOutBinaryScamRecall: Number(recall.toFixed(4)),
      heldOutBinaryScamF1: binaryF1,
    },
    classes: CLASSES,
    vocab: full.vocab,
    idf: full.idf.map((v) => Number(v.toFixed(5))),
    models: fullModels,
  };

  const outPath = path.resolve(process.cwd(), 'src/lib/scam-model-artifact.json');
  fs.writeFileSync(outPath, JSON.stringify(artifact));
  console.log('Trained ML artifact written to:', outPath);
  console.log('Vocabulary features:', full.vocab.length);
  console.log('Held-out validation metrics:', artifact.metrics);
}

main();
