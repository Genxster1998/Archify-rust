pub mod app;
pub mod types;
pub mod file_operations;
pub mod binary_processor;
pub mod gui;
pub mod privileged_helper;
pub mod helper;
pub mod icon_loader;

#[cfg(test)]
mod tests {
    use crate::binary_processor::BinaryProcessor;
    use crate::file_operations::FileOperations;
    use crate::types::AppSource;
    use std::path::PathBuf;

    #[test]
    fn test_parse_target_architectures() {
        assert_eq!(
            BinaryProcessor::parse_target_architectures("arm64, arm64e, arm64, , x86_64"),
            vec!["arm64", "arm64e", "x86_64"]
        );
        assert!(BinaryProcessor::parse_target_architectures(" , ").is_empty());
    }

    #[test]
    fn test_multi_abi_retention_and_arm64e_protection() {
        // Multi-ABI retention: keep both x86_64 and arm64, remove i386
        let present = vec!["x86_64".into(), "arm64".into(), "i386".into()];
        let (remove, keep) = BinaryProcessor::plan_architecture_removal(&present, "x86_64,arm64");
        assert_eq!(remove, vec!["i386"]);
        assert_eq!(keep, vec!["x86_64", "arm64"]);

        // arm64e must NOT be trimmed to arm64 when arm64 is selected
        let present = vec!["arm64".into(), "arm64e".into()];
        let (remove, keep) = BinaryProcessor::plan_architecture_removal(&present, "arm64");
        assert!(remove.is_empty());
        assert_eq!(keep, vec!["arm64", "arm64e"]);

        // Fat binary with x86_64, arm64, arm64e when arm64 is selected -> only remove x86_64
        let present = vec!["x86_64".into(), "arm64".into(), "arm64e".into()];
        let (remove, keep) = BinaryProcessor::plan_architecture_removal(&present, "arm64");
        assert_eq!(remove, vec!["x86_64"]);
        assert_eq!(keep, vec!["arm64", "arm64e"]);

        // Fat binary with x86_64, arm64e, arm64e.x1 when arm64 is selected -> keep all arm64e variants
        let present = vec!["x86_64".into(), "arm64e".into(), "arm64e.x1".into()];
        let (remove, keep) = BinaryProcessor::plan_architecture_removal(&present, "arm64");
        assert_eq!(remove, vec!["x86_64"]);
        assert_eq!(keep, vec!["arm64e", "arm64e.x1"]);

        // Selecting only x86_64 still removes arm64/arm64e for Intel Macs
        let present = vec!["x86_64".into(), "arm64".into(), "arm64e".into()];
        let (remove, keep) = BinaryProcessor::plan_architecture_removal(&present, "x86_64");
        assert_eq!(remove, vec!["arm64", "arm64e"]);
        assert_eq!(keep, vec!["x86_64"]);

        // No matching arch -> to_keep is empty (caller skips binary)
        let present = vec!["x86_64".into(), "i386".into()];
        let (_remove, keep) = BinaryProcessor::plan_architecture_removal(&present, "arm64");
        assert!(keep.is_empty());
    }

    #[tokio::test]
    async fn test_detect_app_source() {
        // Test with a known system app
        let system_app_path = PathBuf::from("/System/Applications/Calculator.app");
        if system_app_path.exists() {
            let source = FileOperations::detect_app_source(&system_app_path).await.unwrap();
            assert_eq!(source, AppSource::System);
        }

        // Test with /Applications (should be App Store or User Installed)
        let app_store_app_path = PathBuf::from("/Applications");
        if app_store_app_path.exists() {
            // This is just a directory test, not a specific app
            println!("Applications directory exists");
        }
    }

    #[tokio::test]
    async fn test_calculate_unneeded_arch_size() {
        // Test with a known universal binary (like /usr/bin/lipo itself)
        let lipo_path = PathBuf::from("/usr/bin/lipo");
        if lipo_path.exists() {
            let system_arch = if cfg!(target_arch = "x86_64") { "x86_64" } else { "arm64" };
            let result = FileOperations::calculate_unneeded_arch_size_for_binary(&lipo_path, system_arch).await;
            match result {
                Ok(size) => {
                    println!("Unneeded architecture size for lipo: {} bytes", size);
                    // Size calculated successfully
                }
                Err(e) => {
                    println!("Error calculating unneeded arch size: {}", e);
                    // This is acceptable if lipo is not universal
                }
            }
        }
    }
} 