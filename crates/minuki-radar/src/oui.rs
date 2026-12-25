//! Compact embedded IEEE OUI (first 3 MAC octets) lookup table for common consumer
//! routers, Apple/mobile devices, NAS boxes, IP cameras, baby monitors, printers, and IoT.

/// Look up a consumer hardware vendor from a MAC address string (`"aa:bb:cc:dd:ee:ff"` or
/// `"AA-BB-CC-DD-EE-FF"`). Returns `None` for locally administered/randomized MACs or unknown OUIs.
pub fn lookup_vendor(mac: &str) -> Option<&'static str> {
    let hex: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(6)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if hex.len() != 6 {
        return None;
    }
    // Check locally administered bit (bit 1 of first octet): iOS/Android/Windows MAC randomization.
    if let Ok(first_byte) = u8::from_str_radix(&hex[0..2], 16) {
        if (first_byte & 0x02) != 0 {
            return None;
        }
    }
    OUI_TABLE
        .binary_search_by_key(&hex.as_str(), |(prefix, _)| *prefix)
        .ok()
        .map(|idx| OUI_TABLE[idx].1)
}

/// Strictly sorted `(6-hex-char OUI, Vendor)` table for O(log n) lookup.
const OUI_TABLE: &[(&str, &str)] = &[
    ("000393", "Apple"),
    ("000C43", "Ralink / MediaTek Router"),
    ("000D93", "Apple"),
    ("000E8E", "SparkLAN"),
    ("000F66", "Linksys"),
    ("001132", "Synology"),
    ("0014BF", "Linksys"),
    ("00156D", "Ubiquiti"),
    ("001788", "Philips Hue"),
    ("0018E7", "Cameo / D-Link"),
    ("001B11", "D-Link"),
    ("001CF0", "D-Link"),
    ("001E58", "D-Link"),
    ("00226B", "Linksys"),
    ("002401", "D-Link"),
    ("0024B2", "Netgear"),
    ("0026F2", "Netgear"),
    ("002722", "Ubiquiti"),
    ("0050F2", "Microsoft"),
    ("008077", "Brother Printer"),
    ("00E04C", "Realtek"),
    ("0418D6", "Ubiquiti"),
    ("04D4C4", "ASUSTeK"),
    ("080027", "VirtualBox"),
    ("08606E", "ASUSTeK"),
    ("089E01", "QNAP"),
    ("0C8063", "TP-Link"),
    ("10BF48", "ASUSTeK"),
    ("10FEED", "TP-Link"),
    ("14CC20", "TP-Link"),
    ("14DAE9", "ASUSTeK"),
    ("18D6C7", "TP-Link"),
    ("18E829", "Ubiquiti"),
    ("1C872C", "ASUSTeK"),
    ("20CF30", "ASUSTeK"),
    ("244BFE", "ASUSTeK"),
    ("245EBE", "QNAP"),
    ("24A43C", "Ubiquiti"),
    ("283B82", "D-Link"),
    ("2C56DC", "ASUSTeK"),
    ("2CAA8E", "Wyze Camera"),
    ("305A3A", "ASUSTeK"),
    ("3085A9", "ASUSTeK"),
    ("30B5C2", "TP-Link"),
    ("3497F6", "ASUSTeK"),
    ("38D547", "ASUSTeK"),
    ("3C15C2", "Apple"),
    ("3C846A", "TP-Link"),
    ("40167E", "ASUSTeK"),
    ("44D9E7", "Ubiquiti"),
    ("482254", "TP-Link"),
    ("4C5E0C", "MikroTik"),
    ("4CEDFB", "ASUSTeK"),
    ("50465D", "ASUSTeK"),
    ("50C7BF", "TP-Link"),
    ("5404A6", "ASUSTeK"),
    ("54A050", "ASUSTeK"),
    ("58D9D5", "TP-Link"),
    ("5C4979", "AVM Fritz!Box"),
    ("5CA6E6", "TP-Link"),
    ("6045CB", "ASUSTeK"),
    ("60A44C", "ASUSTeK"),
    ("647002", "TP-Link"),
    ("68FF7B", "TP-Link"),
    ("6C3B6B", "MikroTik"),
    ("6CB0CE", "Netgear"),
    ("704D7B", "ASUSTeK"),
    ("708BCD", "ASUSTeK"),
    ("744CA1", "ASUSTeK"),
    ("7483C2", "Ubiquiti"),
    ("74DA88", "TP-Link"),
    ("7824AF", "ASUSTeK"),
    ("788A20", "Ubiquiti"),
    ("7C10C9", "ASUSTeK"),
    ("7C2EBD", "Google"),
    ("7C8BCA", "TP-Link"),
    ("802AA8", "Ubiquiti"),
    ("8416F9", "TP-Link"),
    ("88D7F6", "ASUSTeK"),
    ("8C8590", "Apple"),
    ("909F33", "EFM / ipTIME"),
    ("9483C4", "GL.iNet"),
    ("98DED0", "TP-Link"),
    ("9C5C8E", "ASUSTeK"),
    ("A036BC", "ASUSTeK"),
    ("A0F3C1", "TP-Link"),
    ("A42BB0", "TP-Link"),
    ("A85E45", "ASUSTeK"),
    ("AC220B", "ASUSTeK"),
    ("AC84C6", "TP-Link"),
    ("AC9E17", "ASUSTeK"),
    ("B06EBF", "ASUSTeK"),
    ("B09575", "TP-Link"),
    ("B0BE76", "TP-Link"),
    ("B42E99", "ASUSTeK"),
    ("B4FBE4", "Ubiquiti"),
    ("B827EB", "Raspberry Pi"),
    ("B869F4", "MikroTik"),
    ("B8E937", "Sonos"),
    ("BC5FF4", "ASRock"),
    ("BCEE7B", "ASUSTeK"),
    ("C025E9", "TP-Link"),
    ("C05627", "Linksys"),
    ("C4AD34", "MikroTik"),
    ("C86000", "ASUSTeK"),
    ("CC2D21", "Tenda"),
    ("CC2DE0", "MikroTik"),
    ("D46E0E", "TP-Link"),
    ("D807B6", "TP-Link"),
    ("D850E6", "ASUSTeK"),
    ("DC4F22", "Espressif IoT"),
    ("DCA632", "Raspberry Pi"),
    ("E03F49", "ASUSTeK"),
    ("E063DA", "Ubiquiti"),
    ("E45F01", "Raspberry Pi"),
    ("E848B8", "TP-Link"),
    ("E89F80", "Linksys"),
    ("EC086B", "TP-Link"),
    ("EC71DB", "Reolink Camera"),
    ("F02F74", "ASUSTeK"),
    ("F07959", "ASUSTeK"),
    ("F09FC2", "Ubiquiti"),
    ("F4F26D", "TP-Link"),
    ("F81A67", "TP-Link"),
    ("F832E4", "ASUSTeK"),
    ("FC7516", "D-Link"),
    ("FCECD9", "Ubiquiti"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oui_table_is_strictly_sorted_and_resolves_vendors() {
        for w in OUI_TABLE.windows(2) {
            assert!(w[0].0 < w[1].0, "OUI_TABLE out of order: {:?} >= {:?}", w[0], w[1]);
        }
        assert_eq!(lookup_vendor("04:d4:c4:11:22:33"), Some("ASUSTeK"));
        assert_eq!(lookup_vendor("00-11-32-aa-bb-cc"), Some("Synology"));
        assert_eq!(lookup_vendor("2c:aa:8e:00:01:02"), Some("Wyze Camera"));
        // Randomized locally-administered MAC (bit 1 set in 0x02) -> None
        assert_eq!(lookup_vendor("02:d4:c4:11:22:33"), None);
    }
}
