// Offline input to the PM4 regression. Keep the planner's own resource and CRC handling.
use metal_plan::{CacheOwnershipTracker, CommandPlan, MemoryLimits, ResourceRegistry};
use native_metal_schema::*;
use std::io::{self, Write};

fn main() {
    let mut resources = ResourceRegistry::new(13, MemoryLimits::default());
    let mut register = |id, va, format| {
        let desc = NmResourceDescriptor {
            token: NmResourceToken { id, generation: 1, kind: ResourceKind::Texture2D as u16, flags: 0 },
            gpu_addr: NmGpuAddress {
                va, address_space_generation: 13, size_bytes: 1 << 20, align_bytes: 4096, flags: 0,
            },
            visibility: ResourceRegistry::default_visibility_for(CoherencyMode::OwnedCoherent, false),
            layout: ImageLayout::Linear as u16,
            pixel_format: format as u16,
            width: 4080, height: 240, stride_bytes: 16320,
        };
        resources.register_resource(desc, None, None).unwrap()
    };
    let src = register(1, 0x1_a400_0000, PixelFormat::Bc7RgbaUnorm);
    let dst = register(2, 0x1_a420_0000, PixelFormat::Bc7RgbaUnormSrgb);
    let mut plan = CommandPlan::new(23, BackendKind::XnuAdreno, 0, 0);
    plan.set_chip_id(0x4405_0a31); // Synthetic slice-qualified ID only.
    plan.blit_copy_texture(src, dst, 4080, 240);
    let batch = plan.freeze_to_batch(&resources, &mut CacheOwnershipTracker::default(), 1).unwrap();
    io::stdout().lock().write_all(&batch.batch_bytes).unwrap();
}
