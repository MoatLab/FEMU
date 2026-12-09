# FEMU's own tests.
#
# Declared here rather than in QEMU's tests/ tree so that everything FEMU adds
# lives under hw/femu/ and rebasing onto a newer QEMU stays a matter of moving
# one directory. The root meson.build reaches this with a single subdir() call,
# placed after qemuutil is declared because these link against it.

femu_unit_tests = {
  'test-femu-hybrid-oracle': files('unit/test-hybrid-oracle.c'),
  'test-femu-nand-media': files('unit/test-nand-media.c',
                                '../nand/nand-media.c'),
  'test-femu-kv-model': files('unit/test-kv-model.c',
                              '../kvssd/kv-model.c'),
  'test-femu-kv-lsm': files('unit/test-kv-lsm.c'),
  'test-femu-kv-pack': files('unit/test-kv-pack.c'),
  'test-femu-onfi-timing': files('unit/test-onfi-timing.c',
                                 '../nand/nand-media.c', '../nand/onfi.c'),
  'test-femu-pqueue': files('unit/test-pqueue.c', '../lib/pqueue.c'),
  'test-femu-ftl-index': files('unit/test-ftl-index.c'),
  'test-femu-opal': files('unit/test-opal.c', '../femu-opal.c',
                          '../femu-hpke.c', '../femu-kmip.c'),
  'test-femu-hpke': files('unit/test-hpke.c', '../femu-hpke.c'),
  'test-femu-kmip': files('unit/test-kmip.c', '../femu-kmip.c'),
  'test-femu-tier-math': files('unit/test-tier-math.c'),
  'test-femu-rber-math': files('unit/test-rber-math.c'),
  'test-femu-gc-fw': files('unit/test-gc-fw.c', '../nand/nand-media.c'),
  'test-femu-precon-math': files('unit/test-precon-math.c'),
  'test-femu-nand-profile': files('unit/test-nand-profile.c',
                                  '../nand/nand-profile.c'),
  'test-femu-fsched': files('unit/test-fsched.c'),
  'test-femu-ext-ops': files('unit/test-ext-ops.c', '../femu-ext-ops.c',
                             '../bbssd/ftl-ops.c'),
}

foreach test_name, test_src : femu_unit_tests
  exe = executable(test_name, test_src, genh, dependencies: [qemuutil])
  test(test_name, exe,
       env: test_env,
       args: ['--tap', '-k'],
       protocol: 'tap',
       timeout: 30,
       suite: ['unit', 'femu-unit'])
endforeach

# The property reference is generated from the binary's own help text, so a
# property without a description, or a reference that no longer matches the
# binary, fails here as well as in CI.
if 'qemu-system-x86_64' in emulators
  test('femu-property-docs', python,
       args: [files('../scripts/gen-property-docs.py'), '--check',
              '--qemu', emulators['qemu-system-x86_64']],
       timeout: 120,
       suite: ['femu-docs'])
endif
