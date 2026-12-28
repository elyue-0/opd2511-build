/* Signed, read-only, single-volume storage. No executable or platform grants. */
#ifndef OPD_BINDING_H
#define OPD_BINDING_H
#include "verified_root.h"

#ifdef __cplusplus
extern "C" {
#endif
struct opd_rule {
    uint64_t bytes;
    uint64_t generation;
    uint8_t volume_uuid[16];
    uint8_t image_sha256[32];
    uint8_t anchor_sha256[32];
};
enum { OPD_IDENTITY = 6 };
/* Generated from an independently selected window, not from manifest fields.
 * The boot environment must protect this rule, the provider and the verifier. */
extern const struct opd_rule opd_root_rule;
int opd_open_for_rule(const struct opd_rule *, const uint8_t *, size_t,
                      const uint8_t[VR_KEY_BYTES], uint64_t, const struct vr_crypto *, struct vr_view *);
int opd_root_open(const uint8_t *, size_t, const uint8_t[VR_KEY_BYTES],
                  uint64_t, const struct vr_crypto *, struct vr_view *);
#ifdef __cplusplus
}
#endif
#endif
