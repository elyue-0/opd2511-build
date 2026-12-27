// Exercise the actual NIR pass with a dynamic index, then specialize it and
// compare the result with each source element using Mesa's constant folder.
#include "nir.h"
#include "nir_builder.h"
#include <assert.h>
#include <stdio.h>

#ifdef NDEBUG
#error These tests require active assertions
#endif

bool nir_lower_small_const_arrays(nir_shader *shader, unsigned max_len);

enum path { DIRECT, LOCAL, SHORT_COPY, MODIFIED };

static unsigned value(unsigned i) { return 0x80001005u ^ (i * i + 17 * i); }

static void exercise(enum path kind, unsigned len, unsigned selected, bool lower)
{
    static const nir_shader_compiler_options options = {0};
    nir_builder b = nir_builder_init_simple_shader(MESA_SHADER_COMPUTE, &options, "small table");
    b.shader->info.workgroup_size[0] = len;
    b.shader->info.workgroup_size[1] = b.shader->info.workgroup_size[2] = 1;
    const glsl_type *type = glsl_array_type(glsl_uint_type(), len, 0);
    nir_variable *table = nir_variable_create(b.shader, nir_var_mem_constant, type, "table");
    nir_constant *init = rzalloc(b.shader, nir_constant);
    table->constant_initializer = init;
    init->num_elements = len;
    init->elements = rzalloc_array(init, nir_constant *, len);
    for (unsigned i = 0; i < len; ++i) {
        init->elements[i] = rzalloc(init, nir_constant);
        init->elements[i]->values[0].u32 = value(i);
    }
    nir_def *fixed = nir_imm_int(&b, selected);
    nir_def *index = nir_load_local_invocation_index(&b);
    nir_deref_instr *base = nir_build_deref_var(&b, table);
    if (kind != DIRECT) {
        nir_variable *tmp = nir_local_variable_create(b.impl, type, "copy");
        nir_deref_instr *local = nir_build_deref_var(&b, tmp);
        nir_memcpy_deref(&b, local, base, nir_imm_int(&b, 4 * (len - (kind == SHORT_COPY))));
        base = local;
    }
    nir_deref_instr *element = nir_build_deref_array(&b, base, index);
    if (kind == MODIFIED)
        nir_store_deref(&b, element, nir_imm_int(&b, 123), 1);
    nir_variable *output = nir_local_variable_create(b.impl, glsl_uint_type(), "sink");
    nir_store_var(&b, output, nir_load_deref(&b, element), 1);
    nir_validate_shader(b.shader, "before table pass");
    assert(nir_lower_small_const_arrays(b.shader, 16) == lower);
    nir_validate_shader(b.shader, "after table pass");
    assert(!nir_lower_small_const_arrays(b.shader, 16));

    unsigned loads = 0, copies = 0, selects = 0;
    nir_intrinsic_instr *sink = NULL;
    nir_foreach_block(block, b.impl) {
        nir_foreach_instr(instr, block) {
            if (instr->type == nir_instr_type_alu)
                selects += nir_instr_as_alu(instr)->op == nir_op_bcsel;
            if (instr->type != nir_instr_type_intrinsic)
                continue;
            nir_intrinsic_instr *in = nir_instr_as_intrinsic(instr);
            loads += in->intrinsic == nir_intrinsic_load_deref;
            copies += in->intrinsic == nir_intrinsic_memcpy_deref;
            if (in->intrinsic == nir_intrinsic_store_deref)
                sink = in;
        }
    }
    assert(sink && loads == !lower && copies == (!lower && kind != DIRECT));
    assert(selects == (lower ? len - 1 : 0));
    if (lower) {
        nir_def_rewrite_uses(index, fixed);
        assert(nir_opt_constant_folding(b.shader));
        nir_validate_shader(b.shader, "after index specialization");
        assert(nir_src_is_const(sink->src[1]));
        assert(nir_src_as_uint(sink->src[1]) == value(selected));
    }
    ralloc_free(b.shader);
}

int main(void)
{
    glsl_type_singleton_init_or_ref();
    unsigned values = 0, kept = 0;
    for (int mode = DIRECT; mode <= LOCAL; ++mode) {
        for (unsigned len = 2; len <= 16; len += 7)
            for (unsigned index = 0; index < len; ++index) {
                exercise(mode, len, index, true);
                ++values;
            }
        exercise(mode, 1, 0, false);
        exercise(mode, 17, 0, false);
        kept += 2;
    }
    exercise(SHORT_COPY, 8, 0, false);
    exercise(MODIFIED, 8, 0, false);
    kept += 2;
    glsl_type_singleton_decref();
    printf("values %u kept %u\n", values, kept);
    return 0;
}
