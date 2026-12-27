/* Expose the loader's three entry slots without modifying the KPM. */
SECTIONS {
    .kpm.init : ALIGN(8) { module_init = .; KEEP(*(.kpm.init)) }
    .kpm.ctl0 : ALIGN(8) { module_ctl = .; KEEP(*(.kpm.ctl0)) }
    .kpm.exit : ALIGN(8) { module_exit = .; KEEP(*(.kpm.exit)) }
}
INSERT AFTER .data;
