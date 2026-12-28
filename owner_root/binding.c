#include "binding.h"

static int equal_bytes(const uint8_t *a, const uint8_t *b, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        if (a[i] != b[i]) return 0;
    return 1;
}

int opd_open_for_rule(const struct opd_rule *rule, const uint8_t *manifest, size_t length,
                      const uint8_t key[VR_KEY_BYTES], uint64_t floor,
                      const struct vr_crypto *provider, struct vr_view *out)
{
    if (!out) return VR_FORMAT;
    *out = (struct vr_view){0};
    if (!rule || !rule->bytes || !rule->generation || !floor || !provider ||
        !provider->sha256 || !key) return VR_FORMAT;

    uint8_t fingerprint[32];
    if (!provider->sha256(key, VR_KEY_BYTES, fingerprint) ||
        !equal_bytes(fingerprint, rule->anchor_sha256, sizeof fingerprint)) return VR_KEY;

    struct vr_view checked;
    if (floor < rule->generation) floor = rule->generation;
    int status = vr_open(manifest, length, key, floor, provider, &checked);
    if (status != VR_OK) return status;
    if (checked.generation != rule->generation || checked.image_bytes != rule->bytes ||
        !equal_bytes(checked.volume_uuid, rule->volume_uuid, sizeof checked.volume_uuid) ||
        !equal_bytes(checked.image_sha256, rule->image_sha256, sizeof checked.image_sha256))
        return OPD_IDENTITY;
    *out = checked;
    return VR_OK;
}

int opd_root_open(const uint8_t *manifest, size_t length, const uint8_t key[VR_KEY_BYTES],
                  uint64_t floor, const struct vr_crypto *provider, struct vr_view *out)
{
    return opd_open_for_rule(&opd_root_rule, manifest, length, key, floor, provider, out);
}
