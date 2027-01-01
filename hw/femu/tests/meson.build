# FEMU's own tests.
#
# Declared here rather than in QEMU's tests/ tree so that everything FEMU adds
# lives under hw/femu/ and rebasing onto a newer QEMU stays a matter of moving
# one directory. The root meson.build reaches this with a single subdir() call,
# placed after qemuutil is declared because these link against it.

femu_cca_guest = static_library(
  'femu-cca-guest',
  files('../tools/cca/cca.c'),
  include_directories: include_directories('../cxlssd'),
  c_args: ['-U_GNU_SOURCE'],
  build_by_default: false,
)

femu_dl = cc.find_library('dl', required: false)

# This subdirectory can be configured without the PCI device build.
femu_model_sources = []
foreach src : fs.read('../core-sources.list').strip().split()
  femu_model_sources += files('../' + src)
endforeach

femu_core_lib = static_library(
  'femu-core',
  femu_model_sources,
  genh,
  include_directories: include_directories('..', '../cxlssd'),
  dependencies: [qemuutil, femu_dl],
  build_by_default: false,
)

femu_core_dep = declare_dependency(link_with: femu_core_lib,
                                   dependencies: [femu_dl])

femu_example_plugin = shared_module(
  'example-policy-plugin',
  files('../tools/femu-plugin-sdk/example-policy-plugin.c'),
  include_directories: include_directories('../inc'),
  name_prefix: '',
  build_by_default: true,
)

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
  'test-femu-cpl-queue': files('unit/test-cpl-queue.c', '../lib/pqueue.c'),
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
  'test-femu-cxl-cache': files('unit/test-cxl-cache.c',
                               '../cxlssd/cache.c'),
  'test-femu-cxl-spte': files('unit/test-cxl-spte.c'),
  'test-femu-cxl-cca-ring': files('unit/test-cxl-cca-ring.c',
                                  '../cxlssd/cca-ring.c'),
  'test-femu-checkpoint-chunks': files('unit/test-checkpoint-chunks.c',
                                       '../femu-checkpoint.c'),
  'test-femu-stream': files('unit/test-stream.c', '../femu-stream.c'),
  'test-femu-zns-ftl-math': files('unit/test-zns-ftl-math.c'),
  'test-femu-causal-dag': files('unit/test-causal-dag.c', '../femu-causal.c'),
  'test-femu-dram-bank': files('unit/test-dram-bank.c'),
  'test-femu-ftl-engine': files('unit/test-ftl-engine.c'),
  'test-femu-plugin-abi': files('unit/test-plugin-abi.c'),
}

femu_unit_inc = include_directories('..', '../cxlssd')
femu_unit_extra_deps = {
  'test-femu-cxl-cca-ring': [
    threads,
    declare_dependency(link_with: femu_cca_guest),
  ],
  'test-femu-checkpoint-chunks': [zlib],
  'test-femu-ftl-engine': [femu_core_dep],
  'test-femu-plugin-abi': [femu_core_dep],
}

femu_unit_env = environment()
femu_unit_env.set('G_TEST_SRCDIR', meson.current_source_dir())
femu_unit_env.set('G_TEST_BUILDDIR', meson.current_build_dir())

foreach test_name, test_src : femu_unit_tests
  exe = executable(test_name, test_src, genh,
                   include_directories: femu_unit_inc,
                   c_args: test_name == 'test-femu-plugin-abi' ?
                           ['-DFEMU_TEST_PLUGIN_PATH="' +
                            femu_example_plugin.full_path() + '"'] : [],
                   dependencies: [qemuutil] +
                                 femu_unit_extra_deps.get(test_name, []))
  test(test_name, exe,
       depends: test_name == 'test-femu-plugin-abi' ? [femu_example_plugin] : [],
       env: femu_unit_env,
       args: ['--tap', '-k'],
       protocol: 'tap',
       timeout: test_name == 'test-femu-cxl-cache' ? 120 : 30,
       suite: ['unit', 'femu-unit'])
endforeach

femu_model_exe = executable(
  'femu-model',
  files('../tools/femu-model/femu-model.c'),
  genh,
  include_directories: femu_unit_inc,
  dependencies: [qemuutil, femu_core_dep],
  build_by_default: true,
)

test('femu-model-cli', python,
     args: [files('check-model-cli.py'), femu_model_exe],
     timeout: 120,
     suite: ['unit', 'femu-unit'])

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
