"""Source-only marker sites. The guest supplies the required ArmVirt video tuple."""
from pathlib import Path

from build_replay.catalog import require
from bootstrap_trace import cold_source as cold

HERE = Path(__file__).resolve().parent
START = cold.FILE
ARM = 'osfmk/arm/arm_init.c'
PE = 'pexpert/arm/pe_identify_machine.c'
DECLARATION = 'extern void opd_s6_mark(unsigned int);\n\n'


def derive(name, before):
    def add(text, anchor, content, *, after=False):
        require(text.count(anchor) == 1, 'diagnostic source anchor')
        return text.replace(anchor, anchor+content if after else content+anchor)

    text = before.decode()
    if name == START:
        def read(part):
            return (HERE/f'optical_{part}.inc').read_text()
        text = add(text, cold.diagnostic.ANCHOR, read('map'), after=True)
        text = add(text, '\t// Set KVA of boot args as first arg\n', read('mark'))
        text = add(text, cold.WARM, '\n'+read('leaf'))
    elif name == ARM:
        text = add(text, '__startup_func\nvoid\narm_init(\n', DECLARATION)
        text = add(text, '\tarm_static_if_init(args);\n', '\topd_s6_mark(2U);\n', after=True)
        text = add(text, '\tarm_vm_init(xmaxmem, args);\n', '\topd_s6_mark(3U);\n')
    elif name == PE:
        text = add(text, 'void\npe_identify_machine(boot_args * bootArgs)\n', DECLARATION)
        text = add(text, '\t\tpanic("OPD2511 missing arm-io base");\n', '\t\topd_s6_mark(0x82U);\n')
    else:
        raise ValueError('unknown optical source')
    return text.encode()
