# Also consumed by the standalone Meson and Make builds. Keep the
# per-target compilation flags separate from the common source list.
femu_device_core = files(fs.read('core-sources.list').strip().split())

system_ss.add(when: 'CONFIG_FEMU_PCI',
              if_true: femu_device_core + files('dma.c', 'dsa-copy.c', 'intr.c', 'nvme-util.c',
                             'nvme-admin.c', 'admin-identify.c',
                             'admin-features.c', 'admin-logs.c',
                             'admin-queues.c', 'admin-events.c',
                             'admin-namespaces.c', 'admin-sanitize.c',
                             'admin-security.c',
                             'nvme-caps.c', 'nvme-io.c', 'io-commands.c',
                             'nvme-fdp.c', 'nvme-quiesce.c',
                             'nvme-rate.c', 'io-stages.c', 'io-resources.c',
                             'nvme-pi.c',
                             'nvme-pel.c', 'femu-persist.c', 'femu-checkpoint.c',
                             'femu-iotrace.c', 'femu-events.c', 'femu-fsched.c', 'femu-frec.c', 'nvme-resv.c', 'nvme-ana.c', 'nvme-lsi.c', 'nvme-streams.c',
                             'femu.c', 'femu-config.c', 'femu-subsys.c',
                             'femu-validate.c',
                             'femu-controller.c', 'femu-workers.c',
                             'femu-namespaces.c',
                             'femu-mmio.c', 'femu-links.c',
                             'femu-dataplane.c', 'femu-test-hooks.c',
                             'femu-props.c', 'femu-query.c', 'femu-stats.c', 'femu-thermal.c', 'femu-power.c', 'femu-pmeas.c', 'femu-wp.c', 'femu-plm.c', 'femu-opal.c', 'femu-hpke.c', 'femu-kmip.c', 'nvme-opal.c', 'femu-sanitize-ns.c', 'femu-cancel.c', 'femu-spdm.c', 'nvme-mi.c', 'nvme-fused.c', 'femu-plp.c', 'femu-sdc.c',
                             'femu-freeze.c', 'nvme-ocp.c', 'femu-ext-ops.c',
                             'femu-sriov.c', 'femu-migrate.c',
                             'femu-migrate-media.c',
                             'femu-migrate-events.c', 'femu-migrate-tracking.c',
                             'femu-stream.c',
                             'femu-nvme-mig.c', 'nvme-cdq.c',
                             'nossd/nop.c',
                             'nand/nand-profile.c',
                             'ocssd/oc-timing.c', 'ocssd/oc12.c',
                             'ocssd/oc20.c', 'zns/zns.c', 'zns/zftl.c',
                             'zns/zns-persist.c',
                             'zns/zns-query.c',
                             'bbssd/bb.c', 'bbssd/ftl.c', 'bbssd/ftl-media.c',
                             'bbssd/ftl-geom.c', 'bbssd/ftl-map.c', 'bbssd/ftl-ops.c', 'bbssd/ftl-persist.c',
                             'bbssd/ftl-line-gc.c', 'bbssd/ftl-exp.c', 'bbssd/ftl-rber.c',
                             'bbssd/ftl-datapath.c', 'bbssd/ftl-fdp.c',
                             'bbssd/ftl-cache.c', 'bbssd/ftl-map-cmt.c',
                             'bbssd/ftl-map-tp.c',
                             'bbssd/ftl-query.c', 'bbssd/ftl-precon.c', 'bbssd/ftl-tier.c', 'bbssd/ftl-durable.c',
                             'bbssd/ftl-map-hybrid.c', 'bbssd/ftl-map-fast.c',
                             'bbssd/ftl-map-coarse.c',
                             'kvssd/kvssd.c', 'kvssd/kvssd-ftl.c',
                             'kvssd/kvssd-admin.c',
                             'csd/csd.c',
                             'csd/cp-slm.c',
                             'lib/rte_ring.c',
                             'backend/dram.c'),
              if_false: files('femu-query-stub.c'))
system_ss.add(when: 'CONFIG_FEMU_PCI', if_true: [files('nvme-fw.c'), zlib])
femu_lz4 = dependency('liblz4', required: false)
if femu_lz4.found()
  system_ss.add(when: 'CONFIG_FEMU_PCI',
                if_true: [declare_dependency(compile_args: ['-DHAVE_FEMU_LZ4'],
                                             dependencies: [femu_lz4])])
endif
# The CSD shared library loader uses GModule even without QEMU plugins
# or modules. In those builds GLib does not bring in GModule for us.
if config_all_devices.has_key('CONFIG_FEMU_PCI') and not gmodule.found()
  femu_gmodule = dependency('gmodule-no-export-2.0', version: glib_req_ver,
                            method: 'pkg-config')
  system_ss.add(when: 'CONFIG_FEMU_PCI', if_true: femu_gmodule)
endif
system_ss.add(when: 'CONFIG_FEMU_CSD_UBPF', if_true: femu_csd_ubpf)
system_ss.add(when: ['CONFIG_FEMU_PCI', 'CONFIG_CXL_MEM_DEVICE'],
              if_true: files('cxlssd/cxlssd.c', 'cxlssd/cache.c',
                             'cxlssd/cca.c', 'cxlssd/cca-ring.c',
                             'cxlssd/dcd.c', 'cxlssd/props.c'))
specific_ss.add(when: 'CONFIG_FEMU_PCI', if_true: files('femu-freeze-kvm.c'))
specific_ss.add(when: ['CONFIG_FEMU_PCI', 'CONFIG_CXL_MEM_DEVICE'],
                if_true: files('cxlssd/qemu-adapter.c', 'cxlssd/cxl-der.c',
                               'cxlssd/cxl-ftl-stream.c', 'cxlssd/cxl-media-state.c',
                               'cxlssd/cxl-type3-state.c'))

subdir('profiles')

# FEMU qtests and the HPKE code they check, built into qos-test by
# tests/qtest/meson.build
femu_qos_test_files = files('tests/qtest/femu-test.c',
                            'tests/qtest/femu-test-reg-core.c',
                            'tests/qtest/femu-test-reg-bbssd-a.c',
                            'tests/qtest/femu-test-reg-bbssd-b.c',
                            'tests/qtest/femu-test-reg-modes.c',
                            'tests/qtest/femu-test-common.c',
                            'tests/qtest/femu-test-nossd-helpers.c',
                            'tests/qtest/femu-test-nossd-core.c',
                            'tests/qtest/femu-test-nossd-admin.c',
                            'tests/qtest/femu-test-nossd-ns.c',
                            'tests/qtest/femu-test-nossd-p2p.c',
                            'tests/qtest/femu-test-bbssd-helpers.c',
                            'tests/qtest/femu-test-bbssd-core.c',
                            'tests/qtest/femu-test-bbssd-media.c',
                            'tests/qtest/femu-test-bbssd-cache.c',
                            'tests/qtest/femu-test-bbssd-power.c',
                            'tests/qtest/femu-test-bbssd-faults.c',
                            'tests/qtest/femu-test-bbssd-telemetry.c',
                            'tests/qtest/femu-test-bbssd-plm.c',
                            'tests/qtest/femu-test-bbssd-tier.c',
                            'tests/qtest/femu-test-bbssd-sched.c',
                            'tests/qtest/femu-test-bbssd-nextgen.c',
                            'tests/qtest/femu-test-props-cov.c',
                            'tests/qtest/femu-test-fdp.c',
                            'tests/qtest/femu-test-zns.c',
                            'tests/qtest/femu-test-ocssd.c',
                            'tests/qtest/femu-test-kv.c',
                            'tests/qtest/femu-test-csd.c',
                            'tests/qtest/femu-test-cxl.c',
                            'tests/qtest/femu-test-modes.c',
                            'tests/qtest/femu-test-kpio.c',
                            'tests/qtest/femu-test-spdm.c',
                            'tests/qtest/femu-test-mi.c',
                            'femu-hpke.c', 'femu-kmip.c')
