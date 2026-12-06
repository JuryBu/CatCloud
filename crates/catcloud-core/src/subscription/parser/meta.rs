use super::SubscriptionUserInfo;
use super::helpers::{
    json_bool_flexible, non_empty_str, parse_i64_flexible, parse_nonneg_u64,
};
use super::{contains_ascii_token, json_to_u16, json_to_u64};
use crate::models::ProxyNode;
use chrono::{DateTime, Utc};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Parse a `Subscription-Userinfo` header such as:
/// `upload=1024; download=2048; total=10737418240; expire=1798761600`.
pub fn parse_userinfo_header(header: &str) -> Option<SubscriptionUserInfo> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut info = SubscriptionUserInfo::default();
    let mut matched_any = false;

    for segment in trimmed.split([';', ',']) {
        let part = segment.trim();
        if part.is_empty() {
            continue;
        }
        let Some((raw_k, raw_v)) = part.split_once('=') else {
            continue;
        };
        let key = raw_k.trim().to_ascii_lowercase();
        let val = raw_v.trim();
        if val.is_empty() {
            continue;
        }

        match key.as_str() {
            "upload" => {
                if let Some(n) = parse_nonneg_u64(val) {
                    info.upload_bytes = n;
                    matched_any = true;
                }
            }
            "download" => {
                if let Some(n) = parse_nonneg_u64(val) {
                    info.download_bytes = n;
                    matched_any = true;
                }
            }
            "total" => {
                if let Some(n) = parse_nonneg_u64(val) {
                    info.total_bytes = n;
                    matched_any = true;
                }
            }
            "expire" => {
                if let Some(ts) = parse_i64_flexible(val) {
                    matched_any = true;
                    info.has_expire_field = true;
                    if ts > 0 {
                        info.expire_timestamp = Some(ts);
                        info.expires_at = DateTime::<Utc>::from_timestamp(ts, 0)
                            .map(|dt| dt.to_rfc3339());
                    } else {
                        info.expire_timestamp = None;
                        info.expires_at = None;
                    }
                }
            }
            _ => {}
        }
    }

    matched_any.then_some(info)
}

/// Extract a traffic billing multiplier from a node name (defaults to `1.0`).
/// Supports forms like `0.5x`, `2x`, `x3`, `X1.5`, `1.5倍`, `0.2倍率`, `2×`.
pub fn extract_multiplier(name: &str) -> f64 {
    static SUFFIX_RE: OnceLock<Regex> = OnceLock::new();
    static PREFIX_RE: OnceLock<Regex> = OnceLock::new();

    let suffix_re = SUFFIX_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[^0-9a-zA-Z.])(\d+(?:\.\d+)?)\s*(?:x|×|✕|倍(?:率)?)(?:$|[^0-9a-zA-Z])")
            .expect("valid suffix multiplier regex")
    });
    if let Some(caps) = suffix_re.captures(name) {
        if let Some(m) = caps.get(1) {
            if let Ok(v) = m.as_str().parse::<f64>() {
                if v.is_finite() && (0.0..=100.0).contains(&v) {
                    return v;
                }
            }
        }
    }

    let prefix_re = PREFIX_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[^0-9a-zA-Z.])(?:x|×|✕)\s*(\d+(?:\.\d+)?)(?:$|[^0-9a-zA-Z])")
            .expect("valid prefix multiplier regex")
    });
    if let Some(caps) = prefix_re.captures(name) {
        if let Some(m) = caps.get(1) {
            if let Ok(v) = m.as_str().parse::<f64>() {
                if v.is_finite() && (0.0..=100.0).contains(&v) {
                    return v;
                }
            }
        }
    }

    1.0
}

/// Decode any standard Unicode Regional Indicator flag emoji pair (e.g. `🇰🇭` -> `"KH"`,
/// `🇳🇿` -> `"NZ"`, `🇬🇧` -> `"UK"`) into a two-letter uppercase ISO region code.
fn extract_flag_region_code(name: &str) -> Option<String> {
    let mut prev: Option<u8> = None;
    for ch in name.chars() {
        if ('\u{1F1E6}'..='\u{1F1FF}').contains(&ch) {
            let letter = b'A' + ((ch as u32 - 0x1F1E6) as u8);
            if let Some(first) = prev {
                let pair = [first, letter];
                let code = std::str::from_utf8(&pair).ok()?;
                return Some(if code == "GB" {
                    "UK".to_string()
                } else {
                    code.to_string()
                });
            }
            prev = Some(letter);
        } else {
            prev = None;
        }
    }
    None
}

/// Infer a two-letter ISO region code from a node display name (defaults to `"UNK"`).
pub fn detect_region_code(name: &str) -> String {
    let flag_code = extract_flag_region_code(name);
    // 1. Universal Unicode Regional Indicator flag emoji pair decoder (highest priority for non-CN flags).
    // When a provider prefixes HK/TW/MO or other specific region nodes with `🇨🇳`
    // (e.g. `🇨🇳 台湾 01`, `🇨🇳 香港 02`, `🇨🇳 澳门 01`), inspect explicit place names and
    // HK/TW/MO tokens first before falling back to `"CN"`.
    if let Some(ref code) = flag_code {
        if code != "CN" {
            return code.clone();
        }
    }

    let upper = name.to_ascii_uppercase();

    // 2. Chinese and full English place names (low false-positive rate; more specific names placed first)
    const PHRASE_RULES: &[(&[&str], &str)] = &[
        // East & Southeast Asia
        (
            &[
                "台湾", "台灣", "台北", "臺北", "新北", "台中", "臺中", "台南", "臺南", "新竹",
                "桃园", "桃園", "彰化", "高雄", "TAIWAN", "TAIPEI",
            ],
            "TW",
        ),
        (&["香港", "九龙", "九龍", "HONG KONG", "HONGKONG"], "HK"),
        (&["澳门", "澳門", "MACAU", "MACAO"], "MO"),
        (&["日本", "东京", "東京", "大阪", "埼玉", "名古屋", "JAPAN", "TOKYO", "OSAKA"], "JP"),
        (&["新加坡", "狮城", "獅城", "SINGAPORE"], "SG"),
        (&["韩国", "韓國", "首尔", "首爾", "春川", "KOREA", "SEOUL"], "KR"),
        (&["马来西亚", "馬來西亞", "吉隆坡", "MALAYSIA"], "MY"),
        (&["泰国", "泰國", "曼谷", "THAILAND", "BANGKOK"], "TH"),
        (&["越南", "河内", "胡志明", "VIETNAM"], "VN"),
        (&["菲律宾", "菲律賓", "马尼拉", "PHILIPPINES", "MANILA"], "PH"),
        (&["印度尼西亚", "印度尼西亞", "印尼", "雅加达", "INDONESIA", "JAKARTA"], "ID"),
        (&["柬埔寨", "金边", "CAMBODIA"], "KH"),
        (&["缅甸", "緬甸", "仰光", "MYANMAR", "BURMA"], "MM"),
        (&["老挝", "寮国", "寮國", "LAOS"], "LA"),
        (&["文莱", "汶莱", "汶萊", "BRUNEI"], "BN"),
        (&["东帝汶", "東帝汶", "TIMOR-LESTE", "EAST TIMOR"], "TL"),
        // South & Central Asia
        (&["印度", "孟买", "孟買", "新德里", "班加罗尔", "INDIA", "MUMBAI"], "IN"),
        (&["巴基斯坦", "PAKISTAN"], "PK"),
        (&["孟加拉", "BANGLADESH"], "BD"),
        (&["尼泊尔", "尼泊爾", "NEPAL"], "NP"),
        (&["斯里兰卡", "斯里蘭卡", "SRI LANKA"], "LK"),
        (&["不丹", "BHUTAN"], "BT"),
        (&["蒙古", "MONGOLIA"], "MN"),
        (&["哈萨克斯坦", "哈薩克斯坦", "哈萨克", "KAZAKHSTAN"], "KZ"),
        (&["乌兹别克斯坦", "烏茲別克斯坦", "UZBEKISTAN"], "UZ"),
        (&["吉尔吉斯斯坦", "KYRGYZSTAN"], "KG"),
        (&["塔吉克斯坦", "TAJIKISTAN"], "TJ"),
        (&["土库曼斯坦", "TURKMENISTAN"], "TM"),
        (&["阿富汗", "AFGHANISTAN"], "AF"),
        // Middle East & Caucasus
        (&["阿联酋", "阿聯酋", "阿拉伯联合酋长国", "迪拜", "杜拜", "阿布扎比", "UNITED ARAB EMIRATES", "DUBAI"], "AE"),
        (&["沙特", "沙乌地", "沙烏地", "利雅得", "SAUDI ARABIA", "SAUDI"], "SA"),
        (&["以色列", "特拉维夫", "ISRAEL"], "IL"),
        (&["巴勒斯坦", "PALESTINE"], "PS"),
        (&["土耳其", "伊斯坦布尔", "TURKEY", "TURKIYE", "ISTANBUL"], "TR"),
        (&["卡塔尔", "卡達", "多哈", "QATAR"], "QA"),
        (&["科威特", "KUWAIT"], "KW"),
        (&["巴林", "BAHRAIN"], "BH"),
        (&["罗马尼亚", "羅馬尼亞", "布加勒斯特", "ROMANIA"], "RO"),
        (&["阿曼", "OMAN"], "OM"),
        (&["约旦", "約旦", "JORDAN"], "JO"),
        (&["黎巴嫩", "LEBANON"], "LB"),
        (&["伊拉克", "IRAQ"], "IQ"),
        (&["也门", "葉門", "YEMEN"], "YE"),
        (&["亚美尼亚", "亞美尼亞", "ARMENIA"], "AM"),
        (&["阿塞拜疆", "AZERBAIJAN"], "AZ"),
        (&["格鲁吉亚", "喬治亞", "GEORGIA"], "GE"),
        // Europe (place compound names before substrings: 罗马尼亚>罗马, 都柏林>柏林, 白俄罗斯>俄罗斯)
        (&["爱尔兰", "愛爾蘭", "都柏林", "IRELAND", "DUBLIN"], "IE"),
        (&["英国", "英國", "伦敦", "倫敦", "UNITED KINGDOM", "BRITAIN", "LONDON"], "UK"),
        (&["德国", "德國", "法兰克福", "法蘭克福", "柏林", "GERMANY", "FRANKFURT"], "DE"),
        (&["法国", "法國", "巴黎", "马赛", "FRANCE", "PARIS"], "FR"),
        (&["荷兰", "荷蘭", "阿姆斯特丹", "NETHERLANDS", "AMSTERDAM"], "NL"),
        (&["瑞士", "苏黎世", "蘇黎世", "SWITZERLAND", "ZURICH"], "CH"),
        (&["瑞典", "斯德哥尔摩", "SWEDEN", "STOCKHOLM"], "SE"),
        (&["意大利", "義大利", "米兰", "米蘭", "罗马", "ITALY", "MILAN"], "IT"),
        (&["西班牙", "马德里", "馬德里", "巴塞罗那", "SPAIN", "MADRID"], "ES"),
        (&["白俄罗斯", "白俄羅斯", "BELARUS"], "BY"),
        (&["俄罗斯", "俄羅斯", "莫斯科", "圣彼得堡", "RUSSIA", "MOSCOW"], "RU"),
        (&["丹麦", "丹麥", "哥本哈根", "DENMARK"], "DK"),
        (&["挪威", "奥斯陆", "NORWAY", "OSLO"], "NO"),
        (&["芬兰", "芬蘭", "赫尔辛基", "FINLAND", "HELSINKI"], "FI"),
        (&["冰岛", "冰島", "雷克雅未克", "ICELAND"], "IS"),
        (&["捷克", "布拉格", "CZECH", "PRAGUE"], "CZ"),
        (&["希腊", "希臘", "雅典", "GREECE", "ATHENS"], "GR"),
        (&["波兰", "波蘭", "华沙", "華沙", "POLAND", "WARSAW"], "PL"),
        (&["乌克兰", "烏克蘭", "基辅", "UKRAINE", "KYIV"], "UA"),
        (&["匈牙利", "布达佩斯", "HUNGARY", "BUDAPEST"], "HU"),
        (&["卢森堡", "盧森堡", "LUXEMBOURG"], "LU"),
        (&["奥地利", "奧地利", "维也纳", "AUSTRIA", "VIENNA"], "AT"),
        (&["比利时", "比利時", "布鲁塞尔", "BELGIUM", "BRUSSELS"], "BE"),
        (&["立陶宛", "维尔纽斯", "LITHUANIA"], "LT"),
        (&["葡萄牙", "里斯本", "PORTUGAL", "LISBON"], "PT"),
        (&["保加利亚", "保加利亞", "索非亚", "BULGARIA"], "BG"),
        (&["克罗地亚", "克羅地亞", "克罗埃西亚", "CROATIA"], "HR"),
        (&["塞尔维亚", "塞爾維亞", "贝尔格莱德", "SERBIA"], "RS"),
        (&["斯洛伐克", "SLOVAKIA"], "SK"),
        (&["斯洛文尼亚", "斯洛維尼亞", "SLOVENIA"], "SI"),
        (&["爱沙尼亚", "愛沙尼亞", "塔林", "ESTONIA"], "EE"),
        (&["拉脱维亚", "拉脫維亞", "里加", "LATVIA"], "LV"),
        (&["摩尔多瓦", "摩爾多瓦", "MOLDOVA"], "MD"),
        (&["阿尔巴尼亚", "阿爾巴尼亞", "ALBANIA"], "AL"),
        (&["北马其顿", "北馬其頓", "马其顿", "NORTH MACEDONIA", "MACEDONIA"], "MK"),
        (&["波黑", "波斯尼亚", "波士尼亞", "BOSNIA"], "BA"),
        (&["塞浦路斯", "賽普勒斯", "CYPRUS"], "CY"),
        (&["马耳他", "馬爾他", "MALTA"], "MT"),
        (&["安道尔", "安道爾", "ANDORRA"], "AD"),
        (&["科索沃", "KOSOVO"], "XK"),
        (&["摩纳哥", "摩納哥", "MONACO"], "MC"),
        (&["圣马力诺", "聖馬利諾", "SAN MARINO"], "SM"),
        (&["直布罗陀", "直布羅陀", "GIBRALTAR"], "GI"),
        // North America
        (
            &[
                "美国", "美國", "洛杉矶", "洛杉磯", "圣何塞", "聖何塞", "西雅图", "西雅圖",
                "硅谷", "矽谷", "纽约", "紐約", "芝加哥", "达拉斯", "達拉斯", "凤凰城",
                "迈阿密", "亚特兰大", "华盛顿", "波士顿", "阿什本",
                "UNITED STATES", "AMERICA", "LOS ANGELES", "SAN JOSE", "SEATTLE", "NEW YORK",
                "SILICON VALLEY", "DALLAS", "CHICAGO", "MIAMI", "ASHBURN",
            ],
            "US",
        ),
        (&["加拿大", "多伦多", "多倫多", "温哥华", "溫哥華", "蒙特利尔", "CANADA", "TORONTO", "VANCOUVER"], "CA"),
        (&["墨西哥", "MEXICO"], "MX"),
        (&["格陵兰", "格陵蘭", "GREENLAND"], "GL"),
        (&["巴拿马", "巴拿馬", "PANAMA"], "PA"),
        (&["哥斯达黎加", "哥斯大黎加", "COSTA RICA"], "CR"),
        (&["牙买加", "牙買加", "JAMAICA"], "JM"),
        (&["波多黎各", "PUERTO RICO"], "PR"),
        (&["百慕大", "BERMUDA"], "BM"),
        (&["巴哈马", "巴哈馬", "BAHAMAS"], "BS"),
        (&["古巴", "CUBA"], "CU"),
        // South America
        (&["阿根廷", "布宜诺斯艾利斯", "ARGENTINA"], "AR"),
        (&["巴西", "圣保罗", "聖保羅", "BRAZIL"], "BR"),
        (&["智利", "圣地亚哥", "CHILE"], "CL"),
        (&["哥伦比亚", "哥倫比亞", "波哥大", "COLOMBIA"], "CO"),
        (&["秘鲁", "秘魯", "利马", "PERU"], "PE"),
        (&["乌拉圭", "烏拉圭", "URUGUAY"], "UY"),
        (&["厄瓜多尔", "厄瓜多爾", "ECUADOR"], "EC"),
        (&["委内瑞拉", "委內瑞拉", "VENEZUELA"], "VE"),
        (&["巴拉圭", "PARAGUAY"], "PY"),
        (&["玻利维亚", "玻利維亞", "BOLIVIA"], "BO"),
        // Oceania
        (&["澳大利亚", "澳大利亞", "澳洲", "悉尼", "墨尔本", "墨爾本", "AUSTRALIA", "SYDNEY", "MELBOURNE"], "AU"),
        (&["新西兰", "紐西蘭", "新西蘭", "奥克兰", "奧克蘭", "NEW ZEALAND", "AUCKLAND"], "NZ"),
        (&["关岛", "關島", "GUAM"], "GU"),
        (&["斐济", "斐濟", "FIJI"], "FJ"),
        (&["巴布亚新几内亚", "巴布亞紐幾內亞", "PAPUA NEW GUINEA"], "PG"),
        // Africa
        (&["南非", "约翰内斯堡", "开普敦", "SOUTH AFRICA", "JOHANNESBURG"], "ZA"),
        (&["埃及", "开罗", "EGYPT", "CAIRO"], "EG"),
        (&["尼日利亚", "奈及利亞", "拉各斯", "NIGERIA", "LAGOS"], "NG"),
        (&["肯尼亚", "肯亞", "内罗毕", "KENYA"], "KE"),
        (&["摩洛哥", "MOROCCO"], "MA"),
        (&["突尼斯", "突尼西亞", "TUNISIA"], "TN"),
        (&["阿尔及利亚", "阿爾及利亞", "ALGERIA"], "DZ"),
        (&["加纳", "迦納", "GHANA"], "GH"),
        (&["安哥拉", "ANGOLA"], "AO"),
        (&["埃塞俄比亚", "衣索比亞", "ETHIOPIA"], "ET"),
        (&["毛里求斯", "模里西斯", "MAURITIUS"], "MU"),
        (&["坦桑尼亚", "坦尚尼亞", "TANZANIA"], "TZ"),
        (&["乌干达", "烏干達", "UGANDA"], "UG"),
        // Special / Other
        (&["南极洲", "南極洲", "南极", "南極", "ANTARCTICA"], "AQ"),
    ];
    for &(patterns, code) in PHRASE_RULES {
        for &pat in patterns {
            if name.contains(pat) || upper.contains(pat) {
                return code.to_string();
            }
        }
    }

    // 2b. When the `🇨🇳` flag emoji is present, check explicit HK/TW/MO standalone tokens
    // before falling back to `"CN"`, without running generic 2-letter country codes like
    // `IT`/`IN`/`AT`/`TR` that could appear as protocol/tag suffixes on mainland nodes.
    if flag_code.as_deref() == Some("CN") {
        const CN_SUBREGION_TOKENS: &[(&str, &str)] = &[
            ("TW", "TW"),
            ("TWN", "TW"),
            ("HK", "HK"),
            ("HKG", "HK"),
            ("MO", "MO"),
        ];
        for &(token, code) in CN_SUBREGION_TOKENS {
            if contains_ascii_token(&upper, token) {
                return code.to_string();
            }
        }
        return "CN".to_string();
    }

    // 3. Standalone ASCII region tokens with non-alphabetic boundaries
    const TOKEN_RULES: &[(&str, &str)] = &[
        ("TW", "TW"),
        ("TWN", "TW"),
        ("HK", "HK"),
        ("HKG", "HK"),
        ("MO", "MO"),
        ("JP", "JP"),
        ("JPN", "JP"),
        ("SG", "SG"),
        ("SGP", "SG"),
        ("KR", "KR"),
        ("KOR", "KR"),
        ("US", "US"),
        ("USA", "US"),
        ("UK", "UK"),
        ("GB", "UK"),
        ("GBR", "UK"),
        ("DE", "DE"),
        ("DEU", "DE"),
        ("FR", "FR"),
        ("NL", "NL"),
        ("CA", "CA"),
        ("AU", "AU"),
        ("IN", "IN"),
        ("TR", "TR"),
        ("MY", "MY"),
        ("TH", "TH"),
        ("VN", "VN"),
        ("PH", "PH"),
        ("RU", "RU"),
        ("AR", "AR"),
        ("BR", "BR"),
        ("CH", "CH"),
        ("SE", "SE"),
        ("IT", "IT"),
        ("ES", "ES"),
        ("IE", "IE"),
        ("KH", "KH"),
        ("MM", "MM"),
        ("NZ", "NZ"),
        ("DK", "DK"),
        ("FI", "FI"),
        ("CZ", "CZ"),
        ("GR", "GR"),
        ("PL", "PL"),
        ("UA", "UA"),
        ("HU", "HU"),
        ("LU", "LU"),
        ("BE", "BE"),
        ("LT", "LT"),
        ("PT", "PT"),
        ("BG", "BG"),
        ("HR", "HR"),
        ("RO", "RO"),
        ("RS", "RS"),
        ("SK", "SK"),
        ("LV", "LV"),
        ("IL", "IL"),
        ("AE", "AE"),
        ("SA", "SA"),
        ("QA", "QA"),
        ("KW", "KW"),
        ("BH", "BH"),
        ("JO", "JO"),
        ("KZ", "KZ"),
        ("UZ", "UZ"),
        ("PK", "PK"),
        ("BD", "BD"),
        ("NP", "NP"),
        ("LK", "LK"),
        ("MN", "MN"),
        ("MX", "MX"),
        ("CL", "CL"),
        ("ZA", "ZA"),
        ("EG", "EG"),
        ("NG", "NG"),
        ("KE", "KE"),
        ("XK", "XK"),
        ("BN", "BN"),
        ("TL", "TL"),
        ("GL", "GL"),
        ("AQ", "AQ"),
    ];
    for &(token, code) in TOKEN_RULES {
        if token == "GB" {
            if contains_gb_region_token(name, &upper) {
                return code.to_string();
            }
        } else if contains_ascii_token(&upper, token) {
            return code.to_string();
        }
    }

    "UNK".to_string()
}

/// Match standalone `GB` as United Kingdom (`UK`) only when it is NOT a traffic capacity unit
/// (such as `100GB`, `12.5 GB`, `GB/月`) or a traffic-notice pseudo-node name (`剩余流量：xxx GB`).
/// Real UK indicators (`🇬🇧`, `英国`, `伦敦`, `UK`, `GBR`) are already matched before reaching here.
fn contains_gb_region_token(original_name: &str, haystack_upper: &str) -> bool {
    const TRAFFIC_NOTICE_KEYWORDS: &[&str] = &[
        "剩余流量",
        "剩餘流量",
        "已用流量",
        "到期",
        "套餐",
        "重置",
        "官网",
        "官網",
        "流量",
    ];
    if TRAFFIC_NOTICE_KEYWORDS
        .iter()
        .any(|kw| original_name.contains(kw))
    {
        return false;
    }

    let bytes = haystack_upper.as_bytes();
    for (start, _) in haystack_upper.match_indices("GB") {
        let end = start + 2;
        let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphabetic();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphabetic();
        if !left_ok || !right_ok {
            continue;
        }

        // Skip capacity units preceded by digits (with optional whitespace), e.g. `100GB`, `12.5 GB`.
        let mut prev = start;
        while prev > 0 && bytes[prev - 1].is_ascii_whitespace() {
            prev -= 1;
        }
        if prev > 0 && bytes[prev - 1].is_ascii_digit() {
            continue;
        }

        // Skip unit suffixes like `GB/月`, `GB/S`.
        if end < bytes.len() && bytes[end] == b'/' {
            continue;
        }

        return true;
    }
    false
}

/// Detect whether a node uses a native TLS/REALITY/443 transport profile
/// suitable for skipping domestic pre-acceleration when `skip_443_native` is enabled.
pub fn detect_is_443_native(
    protocol: &str,
    port: u16,
    raw_config: &serde_json::Value,
) -> bool {
    if port != 443 {
        return false;
    }

    let proto = normalize_protocol(protocol);
    let has_reality = raw_config
        .get("reality-opts")
        .is_some_and(|v| !v.is_null());
    let tls_flag = raw_config.get("tls").and_then(serde_json::Value::as_bool);

    match proto.as_str() {
        "trojan" | "anytls" | "hysteria2" | "tuic" | "hysteria" => true,
        "vless" => {
            if has_reality {
                true
            } else {
                // VLESS on port 443 defaults to TLS/REALITY unless explicitly disabled.
                tls_flag.unwrap_or(true)
            }
        }
        "vmess" | "http" | "socks5" => has_reality || tls_flag.unwrap_or(false),
        "ss" => {
            if has_reality || tls_flag.unwrap_or(false) {
                return true;
            }
            raw_config
                .get("plugin-opts")
                .and_then(|o| o.get("tls"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
        }
        _ => has_reality || tls_flag.unwrap_or(false),
    }
}

/// Normalize protocol alias strings to canonical lowercase Mihomo names.
pub fn normalize_protocol(proto: &str) -> String {
    match proto.trim().to_ascii_lowercase().as_str() {
        "hy2" | "hysteria2" => "hysteria2".to_string(),
        "shadowsocks" | "ss" => "ss".to_string(),
        "socks" | "socks5" => "socks5".to_string(),
        other => other.to_string(),
    }
}

/// Compute a stable physical deduplication fingerprint for a `ProxyNode`.
///
/// Combines normalized `(protocol, server, port)` with core authentication and transport
/// parameters from `raw_config` (`uuid`, `password`/`auth-str`, `username`, `token`, `cipher`,
/// `alterId`, `tls`, `sni`/`servername`, `network`, `ws-opts`, `grpc-opts`, `h2-opts`,
/// `http-opts`, `reality-opts`, `alpn`, `flow`, `obfs`, `obfs-password`, `plugin`,
/// `plugin-opts`, `ports`, `congestion-controller`, `udp-relay-mode`).
///
/// Display metadata (`name`, `sub_id`, `tags`, `dialer-proxy`, `skip-cert-verify`, `udp`) is
/// intentionally excluded so renamed nodes match reliably while distinct accounts sharing the
/// same IP and port never collide.
pub fn node_dedup_fingerprint(node: &ProxyNode) -> String {
    let raw_obj = node.raw_config.as_object();

    let raw_proto = if !node.protocol.trim().is_empty() {
        node.protocol.as_str()
    } else {
        raw_obj
            .and_then(|o| o.get("type").or_else(|| o.get("protocol")))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
    };
    let protocol = normalize_protocol(raw_proto);

    let raw_server = if !node.server.trim().is_empty() {
        node.server.as_str()
    } else {
        raw_obj
            .and_then(|o| o.get("server"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
    };
    let server = raw_server
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();

    let port = if node.port > 0 {
        node.port
    } else {
        raw_obj
            .and_then(|o| o.get("port"))
            .and_then(json_to_u16)
            .unwrap_or(0)
    };

    let mut core_fields: BTreeMap<&'static str, serde_json::Value> = BTreeMap::new();
    if let Some(obj) = raw_obj {
        if let Some(uuid) = non_empty_str(obj.get("uuid").or_else(|| obj.get("id"))) {
            core_fields.insert("uuid", serde_json::Value::String(uuid.to_ascii_lowercase()));
        }
        if let Some(pw) = non_empty_str(
            obj.get("password")
                .or_else(|| obj.get("auth-str"))
                .or_else(|| obj.get("auth_str")),
        ) {
            core_fields.insert("password", serde_json::Value::String(pw.to_string()));
        }
        if let Some(user) = non_empty_str(obj.get("username")) {
            core_fields.insert("username", serde_json::Value::String(user.to_string()));
        }
        if let Some(token) = non_empty_str(obj.get("token")) {
            core_fields.insert("token", serde_json::Value::String(token.to_string()));
        }
        if let Some(cipher) = non_empty_str(
            obj.get("cipher")
                .or_else(|| obj.get("method"))
                .or_else(|| obj.get("security")),
        ) {
            core_fields.insert(
                "cipher",
                serde_json::Value::String(cipher.to_ascii_lowercase()),
            );
        }
        if let Some(aid) = obj
            .get("alterId")
            .or_else(|| obj.get("alter-id"))
            .or_else(|| obj.get("alter_id"))
            .and_then(json_to_u64)
            .filter(|&v| v > 0)
        {
            core_fields.insert("alter_id", serde_json::Value::Number(aid.into()));
        }

        let implicit_tls = matches!(
            protocol.as_str(),
            "trojan" | "anytls" | "hysteria2" | "hysteria" | "tuic"
        );
        if !implicit_tls {
            if let Some(true) = json_bool_flexible(obj.get("tls")) {
                core_fields.insert("tls", serde_json::Value::Bool(true));
            }
        }

        if let Some(sni) = non_empty_str(
            obj.get("sni")
                .or_else(|| obj.get("servername"))
                .or_else(|| obj.get("server_name")),
        ) {
            core_fields.insert("sni", serde_json::Value::String(sni.to_ascii_lowercase()));
        }

        if let Some(network) = non_empty_str(obj.get("network")) {
            let net_lower = network.to_ascii_lowercase();
            if net_lower != "tcp" {
                core_fields.insert("network", serde_json::Value::String(net_lower));
            }
        }

        if let Some(ws) = obj.get("ws-opts").and_then(canonicalize_ws_opts) {
            core_fields.insert("ws-opts", ws);
        }
        if let Some(grpc) = obj.get("grpc-opts").and_then(canonicalize_grpc_opts) {
            core_fields.insert("grpc-opts", grpc);
        }
        if let Some(h2) = obj.get("h2-opts").and_then(canonicalize_json_value) {
            core_fields.insert("h2-opts", h2);
        }
        if let Some(http) = obj.get("http-opts").and_then(canonicalize_json_value) {
            core_fields.insert("http-opts", http);
        }
        if let Some(reality) = obj.get("reality-opts").and_then(canonicalize_reality_opts) {
            core_fields.insert("reality-opts", reality);
        }
        if let Some(alpn) = obj.get("alpn").and_then(canonicalize_alpn) {
            core_fields.insert("alpn", alpn);
        }
        if let Some(flow) = non_empty_str(obj.get("flow")) {
            core_fields.insert("flow", serde_json::Value::String(flow.to_ascii_lowercase()));
        }
        if let Some(obfs) = non_empty_str(obj.get("obfs")) {
            core_fields.insert("obfs", serde_json::Value::String(obfs.to_ascii_lowercase()));
        }
        if let Some(obfs_pw) = non_empty_str(
            obj.get("obfs-password")
                .or_else(|| obj.get("obfs_password")),
        ) {
            core_fields.insert(
                "obfs-password",
                serde_json::Value::String(obfs_pw.to_string()),
            );
        }
        if let Some(plugin) = non_empty_str(obj.get("plugin")) {
            core_fields.insert(
                "plugin",
                serde_json::Value::String(plugin.to_ascii_lowercase()),
            );
        }
        if let Some(plugin_opts) = obj.get("plugin-opts").and_then(canonicalize_json_value) {
            core_fields.insert("plugin-opts", plugin_opts);
        }
        if let Some(ports) = non_empty_str(obj.get("ports")) {
            core_fields.insert("ports", serde_json::Value::String(ports.to_string()));
        }
        if let Some(cc) = non_empty_str(
            obj.get("congestion-controller")
                .or_else(|| obj.get("congestion_control")),
        ) {
            core_fields.insert(
                "congestion-controller",
                serde_json::Value::String(cc.to_ascii_lowercase()),
            );
        }
        if let Some(udp_mode) = non_empty_str(
            obj.get("udp-relay-mode")
                .or_else(|| obj.get("udp_relay_mode")),
        ) {
            core_fields.insert(
                "udp-relay-mode",
                serde_json::Value::String(udp_mode.to_ascii_lowercase()),
            );
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(b"catcloud-node-fp-v1\x1f");
    hasher.update(protocol.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(server.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(port.to_string().as_bytes());
    for (k, v) in core_fields {
        hasher.update(b"\x1f");
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hash_canonical_json(&mut hasher, &v);
    }
    hex::encode(hasher.finalize())
}

fn canonicalize_json_value(val: &serde_json::Value) -> Option<serde_json::Value> {
    match val {
        serde_json::Value::Null => None,
        serde_json::Value::Bool(b) => Some(serde_json::Value::Bool(*b)),
        serde_json::Value::Number(n) => Some(serde_json::Value::Number(n.clone())),
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| serde_json::Value::String(trimmed.to_string()))
        }
        serde_json::Value::Array(arr) => {
            let cleaned: Vec<serde_json::Value> =
                arr.iter().filter_map(canonicalize_json_value).collect();
            (!cleaned.is_empty()).then_some(serde_json::Value::Array(cleaned))
        }
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                let key = k.trim();
                if key.is_empty() {
                    continue;
                }
                if let Some(cv) = canonicalize_json_value(v) {
                    sorted.insert(key.to_string(), cv);
                }
            }
            if sorted.is_empty() {
                None
            } else {
                let mut out = serde_json::Map::with_capacity(sorted.len());
                for (k, v) in sorted {
                    out.insert(k, v);
                }
                Some(serde_json::Value::Object(out))
            }
        }
    }
}

fn canonicalize_ws_opts(val: &serde_json::Value) -> Option<serde_json::Value> {
    let obj = val.as_object()?;
    let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for (k, v) in obj {
        let key_lower = k.trim().to_ascii_lowercase();
        if key_lower.is_empty() {
            continue;
        }
        if key_lower == "headers" {
            if let Some(hdrs) = v.as_object() {
                let mut norm_hdrs: BTreeMap<String, serde_json::Value> = BTreeMap::new();
                for (hk, hv) in hdrs {
                    let hk_lower = hk.trim().to_ascii_lowercase();
                    if hk_lower.is_empty() {
                        continue;
                    }
                    if let Some(cv) = canonicalize_json_value(hv) {
                        let cv = if hk_lower == "host" {
                            match cv {
                                serde_json::Value::String(s) => {
                                    serde_json::Value::String(s.to_ascii_lowercase())
                                }
                                other => other,
                            }
                        } else {
                            cv
                        };
                        norm_hdrs.insert(hk_lower, cv);
                    }
                }
                if !norm_hdrs.is_empty() {
                    let mut out = serde_json::Map::with_capacity(norm_hdrs.len());
                    for (hk, hv) in norm_hdrs {
                        out.insert(hk, hv);
                    }
                    sorted.insert("headers".to_string(), serde_json::Value::Object(out));
                }
            }
        } else if let Some(cv) = canonicalize_json_value(v) {
            sorted.insert(key_lower, cv);
        }
    }
    if sorted.is_empty() {
        None
    } else {
        let mut out = serde_json::Map::with_capacity(sorted.len());
        for (k, v) in sorted {
            out.insert(k, v);
        }
        Some(serde_json::Value::Object(out))
    }
}

fn canonicalize_grpc_opts(val: &serde_json::Value) -> Option<serde_json::Value> {
    let obj = val.as_object()?;
    let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for (k, v) in obj {
        let key_norm = match k.trim().to_ascii_lowercase().as_str() {
            "grpc-service-name" | "service-name" | "service_name" => {
                "grpc-service-name".to_string()
            }
            "" => continue,
            other => other.to_string(),
        };
        if let Some(cv) = canonicalize_json_value(v) {
            sorted.insert(key_norm, cv);
        }
    }
    if sorted.is_empty() {
        None
    } else {
        let mut out = serde_json::Map::with_capacity(sorted.len());
        for (k, v) in sorted {
            out.insert(k, v);
        }
        Some(serde_json::Value::Object(out))
    }
}

fn canonicalize_reality_opts(val: &serde_json::Value) -> Option<serde_json::Value> {
    let obj = val.as_object()?;
    let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for (k, v) in obj {
        let key_norm = match k.trim().to_ascii_lowercase().as_str() {
            "public-key" | "public_key" => "public-key".to_string(),
            "short-id" | "short_id" => "short-id".to_string(),
            "spider-x" | "spider_x" => "spider-x".to_string(),
            "" => continue,
            other => other.to_string(),
        };
        if let Some(cv) = canonicalize_json_value(v) {
            sorted.insert(key_norm, cv);
        }
    }
    if sorted.is_empty() {
        None
    } else {
        let mut out = serde_json::Map::with_capacity(sorted.len());
        for (k, v) in sorted {
            out.insert(k, v);
        }
        Some(serde_json::Value::Object(out))
    }
}

fn canonicalize_alpn(val: &serde_json::Value) -> Option<serde_json::Value> {
    let mut items: Vec<String> = Vec::new();
    match val {
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let t = s.trim().to_ascii_lowercase();
                    if !t.is_empty() {
                        items.push(t);
                    }
                }
            }
        }
        serde_json::Value::String(s) => {
            for part in s.split(',') {
                let t = part.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    items.push(t);
                }
            }
        }
        _ => {}
    }
    (!items.is_empty()).then(|| {
        serde_json::Value::Array(items.into_iter().map(serde_json::Value::String).collect())
    })
}

fn hash_canonical_json(hasher: &mut Sha256, val: &serde_json::Value) {
    match val {
        serde_json::Value::Null => hasher.update(b"null"),
        serde_json::Value::Bool(b) => {
            hasher.update(if *b { b"true".as_slice() } else { b"false".as_slice() })
        }
        serde_json::Value::Number(n) => hasher.update(n.to_string().as_bytes()),
        serde_json::Value::String(s) => {
            hasher.update(b"s:");
            hasher.update((s.len() as u64).to_le_bytes());
            hasher.update(b":");
            hasher.update(s.as_bytes());
        }
        serde_json::Value::Array(arr) => {
            hasher.update(b"[");
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    hasher.update(b",");
                }
                hash_canonical_json(hasher, item);
            }
            hasher.update(b"]");
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            hasher.update(b"{");
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    hasher.update(b",");
                }
                hasher.update((k.len() as u64).to_le_bytes());
                hasher.update(b":");
                hasher.update(k.as_bytes());
                hasher.update(b"=");
                hash_canonical_json(hasher, v);
            }
            hasher.update(b"}");
        }
    }
}

/// Extract descriptive tags from node display metadata.
pub fn extract_auto_tags(name: &str, multiplier: f64) -> Vec<String> {
    let upper = name.to_ascii_uppercase();
    let mut tags = Vec::new();
    let mut push = |tag: &str| {
        if !tags.iter().any(|t: &String| t == tag) {
            tags.push(tag.to_string());
        }
    };

    if name.contains("家宽")
        || name.contains("家寬")
        || name.contains("住宅")
        || upper.contains("RESIDENTIAL")
        || contains_ascii_token(&upper, "ISP")
    {
        push("residential");
    }
    if name.contains("原生") || upper.contains("NATIVE") {
        push("native");
    }
    if upper.contains("IPLC") || upper.contains("IEPL") || name.contains("专线") || name.contains("專線")
    {
        push("iplc");
    }
    if name.contains("中转") || name.contains("中轉") || upper.contains("RELAY") {
        push("relay");
    }
    if name.contains("直连") || name.contains("直連") || contains_ascii_token(&upper, "DIRECT") {
        push("direct");
    }
    if contains_ascii_token(&upper, "AI")
        || upper.contains("CHATGPT")
        || upper.contains("OPENAI")
        || upper.contains("CLAUDE")
        || upper.contains("GEMINI")
    {
        push("ai");
    }
    if multiplier == 0.0 || name.contains("免费") || name.contains("免費") {
        push("free");
    }

    tags
}
