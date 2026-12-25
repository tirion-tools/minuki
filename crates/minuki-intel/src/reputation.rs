//! Domain reputation, checkout destination safety, and plain-English navigation assessment
//! built directly on `tirion-tools/libmaillookalike`.

use std::collections::HashSet;
use std::sync::Arc;

use maillookalike::links::{self, LinkFacts, LinkLists, LinkListsData, source};
use maillookalike::{Brand, Engine, IdnReason, Options, Profile, Psl, Severity, Url};
use serde::{Deserialize, Serialize};

use crate::blocklist::{Blocklist, Category};

/// Plain-English alert formatted for non-technical users (zero jargon in primary copy;
/// technical details isolated behind `technical_detail`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlainAlert {
    pub title: String,
    pub summary: String,
    pub action: String,
    pub technical_detail: String,
}

/// Curated set of legitimate payment-processor registrable domains (eTLD+1).
#[derive(Debug, Clone)]
pub struct PaymentAllowlist {
    domains: HashSet<String>,
}

impl Default for PaymentAllowlist {
    fn default() -> Self {
        Self::builtin()
    }
}

impl PaymentAllowlist {
    pub fn builtin() -> Self {
        const PROCESSORS: &[&str] = &[
            "stripe.com",
            "stripe.network",
            "adyen.com",
            "adyenpayments.com",
            "braintreegateway.com",
            "braintree-api.com",
            "paypal.com",
            "paypalobjects.com",
            "venmo.com",
            "squareup.com",
            "squarecdn.com",
            "klarna.com",
            "klarnacdn.net",
            "shopify.com",
            "shopifycs.com",
            "shop.app",
            "checkout.com",
            "worldpay.com",
            "authorize.net",
            "cybersource.com",
            "apple.com",
            "google.com",
            "affirm.com",
            "afterpay.com",
            "clearpay.co.uk",
            "sezzle.com",
            "zip.co",
            "razorpay.com",
            "mollie.com",
            "recurly.com",
            "chargebee.com",
            "bolt.com",
            "paddle.com",
            "fastspring.com",
            "globalpayments.com",
            "elavon.com",
            "fiserv.com",
            "cardconnect.com",
            "moneris.com",
            "bambora.com",
            "nuvei.com",
            "payu.com",
            "mercadopago.com",
            "trustly.com",
            "gocardless.com",
            "cardinalcommerce.com",
            "accertify.net",
            "forter.com",
            "signifyd.com",
            "riskified.com",
            "amazon.com",
            "amazonpay.com",
        ];
        Self {
            domains: PROCESSORS.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    pub fn is_trusted_payment_domain(&self, registrable_domain: &str) -> bool {
        !registrable_domain.is_empty() && self.domains.contains(registrable_domain)
    }

    pub fn add(&mut self, registrable_domain: impl Into<String>) {
        self.domains
            .insert(registrable_domain.into().to_ascii_lowercase());
    }
}

/// Decision for an outbound network request carrying payment-card data from a checkout page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckoutVerdict {
    AllowFirstParty,
    AllowPaymentProcessor,
    UnrecognizedThirdParty,
    Block,
}

/// Full assessment of an outbound checkout data transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckoutAssessment {
    pub verdict: CheckoutVerdict,
    pub page_registrable: String,
    pub destination_host: String,
    pub destination_registrable: String,
    pub blocklist_categories: Vec<String>,
    pub suspicious_skimmer_domain: bool,
    pub alert: Option<PlainAlert>,
}

/// Assess whether an outbound request from `page_url` to `destination_url` is a safe checkout
/// destination (first-party store or trusted payment processor) or a potential Magecart skimmer.
pub fn assess_checkout_destination(
    page_url: &str,
    destination_url: &str,
    blocklist: &Blocklist,
    allowlist: &PaymentAllowlist,
    psl: &Psl,
) -> CheckoutAssessment {
    let page_reg = match Url::parse_with_refusal(page_url) {
        Ok(page) => {
            let r = psl.registrable(&page.host);
            if r.is_empty() { page.host } else { r }
        }
        Err(_) => String::new(),
    };

    let dest = match Url::parse_with_refusal(destination_url) {
        Ok(u) => u,
        Err(refusal) => {
            return CheckoutAssessment {
                verdict: CheckoutVerdict::Block,
                page_registrable: page_reg.clone(),
                destination_host: String::new(),
                destination_registrable: String::new(),
                blocklist_categories: Vec::new(),
                suspicious_skimmer_domain: true,
                alert: Some(PlainAlert {
                    title: "Blocked a possible credit card skimmer on this page".to_string(),
                    summary: "A script on this checkout tried to send your payment card details to a malformed or disguised web address.".to_string(),
                    action: "Do not complete checkout here. Consider paying with PayPal/Apple Pay or calling the store.".to_string(),
                    technical_detail: format!("page_etld1={page_reg} dest_refusal={refusal:?}"),
                }),
            };
        }
    };

    // Refuse raw IP literals and embedded-credential userinfo URLs on checkout card transfers.
    if dest.ip || dest.userinfo {
        let reason = if dest.ip {
            "raw IP address instead of a normal store website"
        } else {
            "disguised web address with hidden credentials"
        };
        return CheckoutAssessment {
            verdict: CheckoutVerdict::Block,
            page_registrable: page_reg.clone(),
            destination_host: dest.host.clone(),
            destination_registrable: String::new(),
            blocklist_categories: Vec::new(),
            suspicious_skimmer_domain: true,
            alert: Some(PlainAlert {
                title: "Blocked a possible credit card skimmer on this page".to_string(),
                summary: format!(
                    "A script on this checkout tried to send your payment card details to a {reason}."
                ),
                action: "Do not complete checkout here. Consider paying with PayPal/Apple Pay or calling the store.".to_string(),
                technical_detail: format!(
                    "page_etld1={page_reg} dest_host={} ip={} userinfo={}",
                    dest.host, dest.ip, dest.userinfo
                ),
            }),
        };
    }

    let dest_host = dest.host;
    let dest_reg = {
        let r = psl.registrable(&dest_host);
        if r.is_empty() {
            dest_host.clone()
        } else {
            r
        }
    };

    // 1. Offline signed blocklist check (Skimmer / Malware / Phishing / C2 / ClickFix)
    let bl = blocklist.lookup_host(&dest_host, psl);
    if bl.matched {
        let cats: Vec<String> = bl.categories.names().into_iter().map(String::from).collect();
        return CheckoutAssessment {
            verdict: CheckoutVerdict::Block,
            page_registrable: page_reg.clone(),
            destination_host: dest_host.clone(),
            destination_registrable: dest_reg.clone(),
            blocklist_categories: cats.clone(),
            suspicious_skimmer_domain: true,
            alert: Some(PlainAlert {
                title: "Blocked a known credit card skimmer on this page".to_string(),
                summary: format!(
                    "Minuki stopped this page from sending your card details to {dest_host}, which is flagged as unsafe."
                ),
                action: "Close this tab and do not re-enter your card here.".to_string(),
                technical_detail: format!(
                    "page_etld1={page_reg} dest_host={dest_host} categories={}",
                    cats.join(",")
                ),
            }),
        };
    }

    // 2. Same registrable site as the store checkout
    if !page_reg.is_empty() && dest_reg == page_reg {
        return CheckoutAssessment {
            verdict: CheckoutVerdict::AllowFirstParty,
            page_registrable: page_reg,
            destination_host: dest_host,
            destination_registrable: dest_reg,
            blocklist_categories: Vec::new(),
            suspicious_skimmer_domain: false,
            alert: None,
        };
    }

    // 3. Verified payment processor
    if allowlist.is_trusted_payment_domain(&dest_reg) {
        return CheckoutAssessment {
            verdict: CheckoutVerdict::AllowPaymentProcessor,
            page_registrable: page_reg,
            destination_host: dest_host,
            destination_registrable: dest_reg,
            blocklist_categories: Vec::new(),
            suspicious_skimmer_domain: false,
            alert: None,
        };
    }

    // 4. Unrecognized third party receiving card digits
    let suspicious_shape = looks_like_skimmer_host(&dest_host, &page_reg);
    let store_label = if page_reg.is_empty() {
        "this store".to_string()
    } else {
        page_reg.clone()
    };

    CheckoutAssessment {
        verdict: CheckoutVerdict::UnrecognizedThirdParty,
        page_registrable: page_reg.clone(),
        destination_host: dest_host.clone(),
        destination_registrable: dest_reg.clone(),
        blocklist_categories: Vec::new(),
        suspicious_skimmer_domain: suspicious_shape,
        alert: Some(PlainAlert {
            title: "Blocked a possible credit card skimmer on this page".to_string(),
            summary: format!(
                "An unrecognized script tried to send your card details to {dest_host}, which doesn't belong to {store_label}."
            ),
            action: "Do not complete checkout here. Consider using PayPal/Apple Pay or calling the store.".to_string(),
            technical_detail: format!(
                "page_etld1={page_reg} dest_host={dest_host} dest_etld1={dest_reg} suspicious_shape={suspicious_shape}"
            ),
        }),
    }
}

/// High-precision heuristic for Magecart/skimmer lookalike CDN hostnames (e.g. `cdn.loweclick.example`,
/// `js.stripe-pay-check.example`, or embedding the store's own brand inside an unrelated domain).
fn looks_like_skimmer_host(dest_host: &str, page_registrable: &str) -> bool {
    let lower = dest_host.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return false;
    }

    // Punycode third-party destination on a checkout page is always high suspicion.
    if labels.iter().any(|l| l.starts_with("xn--")) {
        return true;
    }

    let first = labels[0];
    let has_asset_prefix = matches!(
        first,
        "cdn" | "static" | "js" | "assets" | "img" | "scripts" | "tag" | "analytics" | "pay"
    );
    let reg_label = labels[labels.len() - 2];
    let has_skimmer_token = ["click", "track", "stat", "cdn", "pay", "checkout", "card", "gate"]
        .iter()
        .any(|tok| reg_label.contains(tok));
    if has_asset_prefix && has_skimmer_token {
        return true;
    }

    if let Some(store_brand) = page_registrable.split('.').next() {
        if store_brand.len() >= 5 && lower.contains(store_brand) {
            return true;
        }
    }

    false
}

/// Detect `RTCGnaw`-style blockchain smart-contract skimmer RPC calls made from a retail checkout
/// (`eth_call` / `eth_getStorageAt` / `eth_getCode` or requests to public BNB/Ethereum/Polygon/Sepolia RPCs).
pub fn is_blockchain_skimmer_rpc(destination_url: &str, payload: &str) -> bool {
    let payload_l = payload.to_ascii_lowercase();
    let has_rpc_method = payload_l.contains("\"eth_call\"")
        || payload_l.contains("\"eth_getstorageat\"")
        || payload_l.contains("\"eth_getcode\"")
        || payload_l.contains("\"eth_getlogs\"");

    let host_l = Url::parse_with_refusal(destination_url)
        .map(|u| u.host.to_ascii_lowercase())
        .unwrap_or_default();

    const RPC_HOST_FRAGMENTS: &[&str] = &[
        "bsc-dataseed",
        "binance.org",
        "sepolia",
        "polygon-rpc",
        "infura.io",
        "alchemy.com",
        "ankr.com",
        "llamarpc.com",
        "publicnode.com",
        "cloudflare-eth.com",
        "quicknode.pro",
        "drpc.org",
        "flashbots.net",
        "rpc.ankr.com",
    ];
    let is_rpc_host = RPC_HOST_FRAGMENTS.iter().any(|f| host_l.contains(f));
    has_rpc_method || is_rpc_host
}

/// Assessment of WebRTC (`RTCPeerConnection` / `RTCDataChannel` / STUN/TURN) activity on a checkout page
/// (catches `KghRtc` / `QuickFetch` / `RTCGnaw` WebRTC exfiltration even when card bytes are encrypted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebRtcAssessment {
    pub should_block: bool,
    pub turn_credential_smuggling: bool,
    pub ice_hosts: Vec<String>,
    pub alert: Option<PlainAlert>,
}

/// Evaluate WebRTC activity (`RTCPeerConnection` config or `RTCDataChannel.send`) triggered while
/// a page is in Sensitive Form Mode (payment card inputs active).
pub fn assess_webrtc_checkout(
    page_url: &str,
    ice_urls: &[String],
    ice_usernames: &[String],
    data_channel_payload_len: usize,
    psl: &Psl,
) -> WebRtcAssessment {
    let page_reg = Url::parse_with_refusal(page_url)
        .map(|u| {
            let r = psl.registrable(&u.host);
            if r.is_empty() { u.host } else { r }
        })
        .unwrap_or_default();

    let mut ice_hosts = Vec::new();
    for raw in ice_urls {
        let stripped = raw
            .trim()
            .trim_start_matches("turns:")
            .trim_start_matches("turn:")
            .trim_start_matches("stuns:")
            .trim_start_matches("stun:")
            .trim_start_matches("//");
        let host_port = stripped.split(['?', '/']).next().unwrap_or(stripped);
        let host = host_port.split(':').next().unwrap_or(host_port).to_ascii_lowercase();
        if !host.is_empty() {
            ice_hosts.push(host);
        }
    }

    // TURN/STUN username smuggling (`KghRtc` encodes card/CVV chunks in TURN `username` field!)
    let turn_credential_smuggling = ice_usernames
        .iter()
        .any(|u| u.len() >= 24 || crate::clickfix::is_high_entropy_ciphertext_blob(u));

    let store_label = if page_reg.is_empty() {
        "this checkout".to_string()
    } else {
        page_reg.clone()
    };

    WebRtcAssessment {
        should_block: true,
        turn_credential_smuggling,
        ice_hosts: ice_hosts.clone(),
        alert: Some(PlainAlert {
            title: "Blocked a hidden WebRTC credit card skimmer on this page".to_string(),
            summary: format!(
                "A script on {store_label} tried to open a hidden peer-to-peer WebRTC channel while payment card fields were active. Card skimmers use WebRTC to sneak card details past normal browser checks."
            ),
            action: "Do not complete checkout here. Close this tab or pay with PayPal/Apple Pay.".to_string(),
            technical_detail: format!(
                "page_etld1={page_reg} webrtc_ice_hosts={} turn_smuggling={turn_credential_smuggling} dc_bytes={data_channel_payload_len}",
                ice_hosts.join(",")
            ),
        }),
    }
}

/// Assessment of a script reading `.value` from a credit-card `<input>` field.
/// Catches compromised third-party supply-chain scripts (`jsDelivr`, chat widgets, accessibility
/// widgets, `CompatSkim`/`Payhijack`/`ChatSDK`/`MasB`) BEFORE they encrypt or exfiltrate the card!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardReaderAssessment {
    pub suspicious: bool,
    pub script_host: String,
    pub script_registrable: String,
    pub shared_cdn_abuse: bool,
    pub alert: Option<PlainAlert>,
}

pub fn assess_card_reader_script(
    page_url: &str,
    script_url: &str,
    allowlist: &PaymentAllowlist,
    psl: &Psl,
) -> CardReaderAssessment {
    let page_reg = Url::parse_with_refusal(page_url)
        .map(|u| {
            let r = psl.registrable(&u.host);
            if r.is_empty() { u.host } else { r }
        })
        .unwrap_or_default();

    let Ok(parsed_script) = Url::parse_with_refusal(script_url) else {
        return CardReaderAssessment {
            suspicious: false,
            script_host: String::new(),
            script_registrable: String::new(),
            shared_cdn_abuse: false,
            alert: None,
        };
    };

    let script_host = parsed_script.host;
    let script_reg = {
        let r = psl.registrable(&script_host);
        if r.is_empty() {
            script_host.clone()
        } else {
            r
        }
    };

    if (!page_reg.is_empty() && script_reg == page_reg)
        || allowlist.is_trusted_payment_domain(&script_reg)
    {
        return CardReaderAssessment {
            suspicious: false,
            script_host,
            script_registrable: script_reg,
            shared_cdn_abuse: false,
            alert: None,
        };
    }

    const SHARED_CDN_HOSTS: &[&str] = &[
        "jsdelivr.net",
        "unpkg.com",
        "githubusercontent.com",
        "cdnjs.cloudflare.com",
        "rawgit.com",
        "githack.com",
        "statically.io",
    ];
    let shared_cdn_abuse = SHARED_CDN_HOSTS.contains(&script_reg.as_str());

    let store_label = if page_reg.is_empty() {
        "this store".to_string()
    } else {
        page_reg.clone()
    };

    CardReaderAssessment {
        suspicious: true,
        script_host: script_host.clone(),
        script_registrable: script_reg.clone(),
        shared_cdn_abuse,
        alert: Some(PlainAlert {
            title: "Warning — An outside script just read your payment card field".to_string(),
            summary: format!(
                "A third-party script loaded from {script_host} (not {store_label} or a recognized payment processor) read the card number you typed."
            ),
            action: "Stop and do not submit this payment form. Use PayPal/Apple Pay or call the store instead.".to_string(),
            technical_detail: format!(
                "page_etld1={page_reg} reader_host={script_host} reader_etld1={script_reg} shared_cdn={shared_cdn_abuse}"
            ),
        }),
    }
}

/// Navigation safety verdict for a URL (top-level page or clicked link).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NavigationVerdict {
    Safe,
    Caution,
    Danger,
}

/// Full navigation/link assessment combining `maillookalike` redirector unwrapping,
/// Chromium 156 IDN spoof checks, lookalike matching, and the signed offline blocklist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavigationAssessment {
    pub verdict: NavigationVerdict,
    pub effective_host: String,
    pub display_host: String,
    pub unwrapped_registrable: Option<String>,
    pub idn_reason: String,
    pub lookalike_of: Option<String>,
    pub blocklist_categories: Vec<String>,
    pub alert: Option<PlainAlert>,
}

/// Default link lists with generic redirector parameters for safe URL unwrapping.
pub fn default_link_lists() -> LinkLists {
    let data = LinkListsData {
        generic_params: vec![
            "url".into(),
            "u".into(),
            "target".into(),
            "dest".into(),
            "destination".into(),
            "redirect".into(),
            "redirect_url".into(),
            "r".into(),
        ],
        ..Default::default()
    };
    LinkLists::compile(&data).expect("default LinkListsData compiles")
}

/// Build a `maillookalike::Engine` seeded with major consumer banking/shopping/account brands
/// for day-0 lookalike and Chromium 156 IDN spoof detection.
pub fn default_brand_engine(psl: Psl) -> Engine {
    const PROTECTED_BRANDS: &[(&str, &str, &str)] = &[
        ("paypal", "PayPal", "paypal.com"),
        ("apple", "Apple", "apple.com"),
        ("icloud", "iCloud", "icloud.com"),
        ("google", "Google", "google.com"),
        ("microsoft", "Microsoft", "microsoft.com"),
        ("amazon", "Amazon", "amazon.com"),
        ("netflix", "Netflix", "netflix.com"),
        ("chase", "Chase", "chase.com"),
        ("bankofamerica", "Bank of America", "bankofamerica.com"),
        ("wellsfargo", "Wells Fargo", "wellsfargo.com"),
        ("citi", "Citi", "citi.com"),
        ("usps", "USPS", "usps.com"),
        ("fedex", "FedEx", "fedex.com"),
        ("ups", "UPS", "ups.com"),
        ("dhl", "DHL", "dhl.com"),
        ("coinbase", "Coinbase", "coinbase.com"),
        ("github", "GitHub", "github.com"),
        ("steam", "Steam", "steampowered.com"),
        ("docusign", "DocuSign", "docusign.com"),
        ("dropbox", "Dropbox", "dropbox.com"),
        ("stripe", "Stripe", "stripe.com"),
    ];

    let brands: Vec<Brand> = PROTECTED_BRANDS
        .iter()
        .map(|(id, name, domain)| Brand {
            id: (*id).to_string(),
            names: vec![(*name).to_string()],
            domains: vec![(*domain).to_string()],
            tokens: vec![(*id).to_string()],
            generic_name: false,
        })
        .collect();

    let mut engine = Engine::new(Arc::new(psl), Options::default());
    engine.set_profile(&Profile {
        brands,
        ..Default::default()
    });
    engine
}

/// Assess a top-level URL or clicked link using `maillookalike` + offline signed `Blocklist`.
pub fn assess_navigation_url(
    raw_url: &str,
    blocklist: &Blocklist,
    engine: &Engine,
    link_lists: &LinkLists,
    psl: &Psl,
) -> NavigationAssessment {
    let facts = LinkFacts {
        href: raw_url.to_string(),
        source: source::CLICK,
        ..Default::default()
    };
    let link_assessment = links::assess(&facts, psl, link_lists);
    let Some(parsed) = link_assessment.url else {
        return NavigationAssessment {
            verdict: NavigationVerdict::Safe,
            effective_host: String::new(),
            display_host: String::new(),
            unwrapped_registrable: None,
            idn_reason: "unparsed".to_string(),
            lookalike_of: None,
            blocklist_categories: Vec::new(),
            alert: None,
        };
    };

    if parsed.userinfo {
        return NavigationAssessment {
            verdict: NavigationVerdict::Danger,
            effective_host: parsed.host.clone(),
            display_host: parsed.host,
            unwrapped_registrable: None,
            idn_reason: "userinfo_trick".to_string(),
            lookalike_of: None,
            blocklist_categories: Vec::new(),
            alert: Some(PlainAlert {
                title: "Careful — This link uses a disguised web address".to_string(),
                summary: "Scammers put a fake website name before an '@' symbol to hide where a link actually goes.".to_string(),
                action: "Go back and type the website address yourself instead.".to_string(),
                technical_detail: format!("userinfo_text={}", parsed.userinfo_text),
            }),
        };
    }

    let unwrapped_reg = if !link_assessment.inner_reg.is_empty()
        && link_assessment.inner_reg != link_assessment.reg
    {
        Some(link_assessment.inner_reg.clone())
    } else {
        None
    };
    let effective_host = unwrapped_reg
        .clone()
        .unwrap_or_else(|| parsed.host.clone());

    // 1. Offline signed blocklist
    let bl = blocklist.lookup_host(&effective_host, psl);
    if bl.matched {
        let cats: Vec<String> = bl.categories.names().into_iter().map(String::from).collect();
        let kind_phrase = if bl.categories.contains(Category::SKIMMER) {
            "a known credit card skimmer"
        } else if bl.categories.contains(Category::CLICKFIX) {
            "a fake verification scam page"
        } else if bl.categories.contains(Category::PHISHING) {
            "a known fake login / phishing site"
        } else {
            "a known malicious website"
        };
        return NavigationAssessment {
            verdict: NavigationVerdict::Danger,
            effective_host: effective_host.clone(),
            display_host: effective_host.clone(),
            unwrapped_registrable: unwrapped_reg,
            idn_reason: "blocklist".to_string(),
            lookalike_of: None,
            blocklist_categories: cats.clone(),
            alert: Some(PlainAlert {
                title: format!("Stop — {effective_host} is flagged as unsafe"),
                summary: format!("This address matches {kind_phrase}."),
                action: "Close this page and navigate directly to the real site from a bookmark."
                    .to_string(),
                technical_detail: format!(
                    "host={effective_host} categories={}",
                    cats.join(",")
                ),
            }),
        };
    }

    // 2. Chromium 156 IDN spoof check + lookalike matching via maillookalike::Engine
    let report = engine.check_host(&effective_host);
    let top_match = report
        .matches
        .iter()
        .max_by_key(|m| m.severity)
        .filter(|m| m.severity >= Severity::Caution);

    if let Some(m) = top_match {
        let target_domain = if !m.matched_domain.is_empty() {
            m.matched_domain.clone()
        } else {
            m.brand.clone()
        };
        let verdict = if m.severity >= Severity::Danger {
            NavigationVerdict::Danger
        } else {
            NavigationVerdict::Caution
        };
        return NavigationAssessment {
            verdict,
            effective_host: effective_host.clone(),
            display_host: report.display.clone(),
            unwrapped_registrable: unwrapped_reg,
            idn_reason: report.idn.as_str().to_string(),
            lookalike_of: Some(target_domain.clone()),
            blocklist_categories: Vec::new(),
            alert: Some(PlainAlert {
                title: format!("Careful — This site looks like a fake copy of {target_domain}"),
                summary: format!(
                    "You are on {effective_host}, which uses look-alike spelling to imitate {target_domain}."
                ),
                action: format!(
                    "Do not sign in here. Type {target_domain} directly into your address bar."
                ),
                technical_detail: format!(
                    "host={effective_host} idn={} match_kind={} target={target_domain}",
                    report.idn.as_str(),
                    m.kind.as_str()
                ),
            }),
        };
    }

    // 3. Chromium 156 IDN spoof check alone (e.g., mixed-script Cyrillic/Latin domain)
    if !report.show_unicode && !matches!(report.idn, IdnReason::Ascii | IdnReason::Safe) {
        return NavigationAssessment {
            verdict: NavigationVerdict::Caution,
            effective_host: effective_host.clone(),
            display_host: report.display.clone(),
            unwrapped_registrable: unwrapped_reg,
            idn_reason: report.idn.as_str().to_string(),
            lookalike_of: if report.similar_to.is_empty() {
                None
            } else {
                Some(report.similar_to.clone())
            },
            blocklist_categories: Vec::new(),
            alert: Some(PlainAlert {
                title: "Careful — This website address uses look-alike characters".to_string(),
                summary: format!(
                    "The real address is {}, which uses mixed or deceptive letters that can look like another site.",
                    report.display
                ),
                action: "Double-check who sent you this link before entering passwords or payment info.".to_string(),
                technical_detail: format!(
                    "host={effective_host} idn={} display={}",
                    report.idn.as_str(),
                    report.display
                ),
            }),
        };
    }

    NavigationAssessment {
        verdict: NavigationVerdict::Safe,
        effective_host,
        display_host: report.display,
        unwrapped_registrable: unwrapped_reg,
        idn_reason: report.idn.as_str().to_string(),
        lookalike_of: None,
        blocklist_categories: Vec::new(),
        alert: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocklist::BlocklistBuilder;
    use crate::embedded_psl;

    #[test]
    fn checkout_allows_first_party_and_stripe_but_blocks_skimmer() {
        let psl = embedded_psl();
        let allowlist = PaymentAllowlist::builtin();
        let mut builder = BlocklistBuilder::new(1);
        builder.insert("cdn.known-skimmer.example", Category::SKIMMER);
        let bl = Blocklist::load_unsigned(&builder.build_raw()).unwrap();

        let fp = assess_checkout_destination(
            "https://www.store-shop.example/checkout",
            "https://api.store-shop.example/v1/pay",
            &bl,
            &allowlist,
            psl,
        );
        assert_eq!(fp.verdict, CheckoutVerdict::AllowFirstParty);
        assert!(fp.alert.is_none());

        let stripe = assess_checkout_destination(
            "https://www.store-shop.example/checkout",
            "https://api.stripe.com/v1/tokens",
            &bl,
            &allowlist,
            psl,
        );
        assert_eq!(stripe.verdict, CheckoutVerdict::AllowPaymentProcessor);
        assert!(stripe.alert.is_none());

        let known = assess_checkout_destination(
            "https://www.store-shop.example/checkout",
            "https://cdn.known-skimmer.example/collect",
            &bl,
            &allowlist,
            psl,
        );
        assert_eq!(known.verdict, CheckoutVerdict::Block);
        assert!(known.alert.is_some());

        let day0 = assess_checkout_destination(
            "https://www.store-shop.example/checkout",
            "https://cdn.fakeclick.example/beacon",
            &bl,
            &allowlist,
            psl,
        );
        assert_eq!(day0.verdict, CheckoutVerdict::UnrecognizedThirdParty);
        assert!(day0.suspicious_skimmer_domain);
        assert!(day0.alert.is_some());

        let raw_ip = assess_checkout_destination(
            "https://www.store-shop.example/checkout",
            "https://198.51.100.7/gate.php",
            &bl,
            &allowlist,
            psl,
        );
        assert_eq!(raw_ip.verdict, CheckoutVerdict::Block);
    }

    #[test]
    fn navigation_catches_cyrillic_idn_paypal_spoof_and_benign_stays_quiet() {
        let psl = embedded_psl();
        let engine = default_brand_engine(psl.clone());
        let links = default_link_lists();
        let bl = Blocklist::empty();

        // Cyrillic 'а' in pаypal.com (`xn--pypal-4ve.com`)
        let spoof =
            assess_navigation_url("https://xn--pypal-4ve.com/login", &bl, &engine, &links, psl);
        assert_ne!(spoof.verdict, NavigationVerdict::Safe);
        assert!(spoof.alert.is_some());

        // Brand lookalike typo (`paypa1.com`)
        let typo = assess_navigation_url("https://paypa1.com/login", &bl, &engine, &links, psl);
        assert_ne!(typo.verdict, NavigationVerdict::Safe);
        assert_eq!(typo.lookalike_of.as_deref(), Some("paypal.com"));

        // Real PayPal stays completely quiet
        let real =
            assess_navigation_url("https://www.paypal.com/signin", &bl, &engine, &links, psl);
        assert_eq!(real.verdict, NavigationVerdict::Safe);
        assert!(real.alert.is_none());
    }
}
