//! The display language of Windows.

use windows::Win32::Globalization::GetUserDefaultUILanguage;

/// Whether the current user's Windows display language is Chinese (any variant).
pub fn display_language_is_chinese() -> bool {
    is_chinese(unsafe { GetUserDefaultUILanguage() })
}

/// The low 10 bits of a language identifier are the language, the rest its region.
fn is_chinese(langid: u16) -> bool {
    const LANG_CHINESE: u16 = 0x04;
    langid & 0x3ff == LANG_CHINESE
}

#[cfg(test)]
mod tests {
    use super::is_chinese;

    #[test]
    fn every_region_of_chinese_counts_and_nothing_else() {
        // Taiwan, China, Hong Kong, Singapore, Macao.
        for id in [0x0404, 0x0804, 0x0c04, 0x1004, 0x1404] {
            assert!(is_chinese(id), "{id:#06x}");
        }
        // English (US, UK), Japanese, Korean, German, Spanish; none; unknown.
        for id in [0x0409, 0x0809, 0x0411, 0x0412, 0x0407, 0x0c0a, 0x0000, 0xffff] {
            assert!(!is_chinese(id), "{id:#06x}");
        }
    }
}
