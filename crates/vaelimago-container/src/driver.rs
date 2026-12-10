//! [`ImageDriver`] implementation for [`BuilderConfig::Container`].

use async_trait::async_trait;
use vaelimago_core::{
    BuildContext, BuildResult, BuilderConfig, ContainerBuilderMode, CoreError, ImageConfig,
    ImageDriver, Result,
};

use crate::disk::ContainerDiskBuilder;
use crate::kvm_runner::validate_container_kvm;
use crate::runtime::detect_runtime;

/// Driver implementing [`BuilderConfig::Container`] (`Oci`, `RootfsToVm`, `KvmInContainer`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ContainerDriver;

#[async_trait]
impl ImageDriver for ContainerDriver {
    fn name(&self) -> &'static str {
        "container"
    }

    fn validate(&self, config: &ImageConfig) -> Result<()> {
        let BuilderConfig::Container(ct) = &config.builder else {
            return Err(CoreError::Validation(
                "ContainerDriver requires a `container` builder config".to_owned(),
            ));
        };
        let _ = detect_runtime(ct.runtime)?;
        if ct.mode == ContainerBuilderMode::KvmInContainer {
            let kvm = ct.kvm.as_ref().ok_or_else(|| {
                CoreError::Validation(
                    "container `kvm-in-container` mode requires `builder.kvm`".to_owned(),
                )
            })?;
            validate_container_kvm(kvm, config.arch)?;
        }
        Ok(())
    }

    async fn build(&self, ctx: &mut BuildContext) -> Result<BuildResult> {
        let BuilderConfig::Container(ct) = ctx.config.builder.clone() else {
            return Err(CoreError::Validation(
                "ContainerDriver requires a `container` builder config".to_owned(),
            ));
        };
        ContainerDiskBuilder::build(&ct, ctx)
    }
}
