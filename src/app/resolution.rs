pub fn summary(value: Option<&str>) -> String {
    label(value, "Unknown resolution")
}

pub fn tile(value: Option<&str>) -> String {
    label(value, "Unknown")
}

fn label(value: Option<&str>, missing: &str) -> String {
    let value = value.unwrap_or_default().trim();
    if value.is_empty() {
        return missing.to_owned();
    }

    if let Some((width, height)) = value.split_once(['x', 'X', '×']) {
        let (width, height) = (width.trim(), height.trim());
        let positive = |s: &str| {
            s.bytes().all(|b| b.is_ascii_digit()) && !s.trim_start_matches('0').is_empty()
        };
        if positive(width) && positive(height) {
            return format!("{width} × {height}");
        }
    }
    value.to_owned()
}

#[cfg(test)]
mod tests {
    use super::{summary, tile};

    #[test]
    fn formats_dimensions_in_both_labels() {
        for display in [summary, tile] {
            assert_eq!(display(Some("3840x2160")), "3840 × 2160");
            assert_eq!(display(Some(" 720 X 01280 ")), "720 × 01280");
            assert_eq!(display(Some("800×600")), "800 × 600");
        }
    }

    #[test]
    fn describes_missing_resolution_in_summary() {
        for value in [None, Some(""), Some(" \t ")] {
            assert_eq!(summary(value), "Unknown resolution");
        }
    }

    #[test]
    fn uses_short_missing_label_in_tile() {
        for value in [None, Some(""), Some(" \t ")] {
            assert_eq!(tile(value), "Unknown");
        }
    }

    #[test]
    fn trims_padding_around_descriptive_text() {
        assert_eq!(summary(Some(" 1080p ")), "1080p");
        assert_eq!(tile(Some(" 1080p ")), "1080p");
    }

    #[test]
    fn preserves_other_reported_text() {
        for value in [
            "1080p",
            "1920x1080 @ 60 Hz",
            "640x480x2",
            "0x720",
            "1280X000",
            "x720",
            "1280x",
            "+1x2",
            "1.5x2",
            "1 2x3",
        ] {
            assert_eq!(summary(Some(value)), value);
            assert_eq!(tile(Some(value)), value);
        }
    }
}
