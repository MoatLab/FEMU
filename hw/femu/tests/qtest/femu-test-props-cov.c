/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * QTest coverage for previously script-only device properties:
 * adaptive_batch, buffer_reuse, channel_hot_k, csd_stage_mbps, fdp_wear_scan,
 * fw_write_ns, kv_lsm_admit, kv_lsm_bloom, kv_lsm_cache, lmetasize,
 * parallel_read_kib, rber_age_pe, shared_data_cache, streams_lru, vid.
 */

#include "qemu/osdep.h"
#include "femu-test.h"

void femu_test_props_bbssd_tuning(void *obj, void *data, QGuestAllocator *alloc)
{
    QOSState *qs;
    QTestState *qts;
    QPCIDevice *pdev, *pdev_pr;
    FemuCtrlState c = { 0 }, c_pr = { 0 };
    uint64_t id_buf, wbuf, rbuf;
    NvmeCmd cmd = { 0 };
    uint16_t vid_pci, vid_id;

    qs = qtest_pc_boot(
        "-M q35 -device femu,id=pt0,addr=4,femu_mode=1,devsz_mb=4,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,"
        "pls_per_lun=1,luns_per_ch=2,nchs=2,pg_rd_lat=500,pg_wr_lat=1000,"
        "blk_er_lat=2000,vid=0x1b36,adaptive_batch=on,fw_write_ns=5000,"
        "buffer_size=16,buffer_reuse=on,"
        "cache_evict=lru,read_cache_mb=1,shared_data_cache=on,"
        "die_stats=on,energy_read_nj=100,energy_prog_nj=400,"
        "energy_erase_nj=2000,channel_mw=1000,die_thermal_tau_ms=1000,"
        "die_thermal_r=50,channel_hot_k=330,rber_ppb=100,"
        "rber_age_double_sec=3600,rber_age_pe=500 "
        "-device femu,id=pt1,addr=5,femu_mode=1,devsz_mb=4,namespaces=2,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,"
        "pls_per_lun=1,luns_per_ch=2,nchs=2,ns_channel_groups=2,"
        "parallel_read_kib=16");
    qts = qs->qts;
    pdev = qpci_device_find(qs->pcibus, QPCI_DEVFN(4, 0));
    pdev_pr = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    g_assert_nonnull(pdev);
    g_assert_nonnull(pdev_pr);

    vid_pci = qpci_config_readw(pdev, PCI_VENDOR_ID);
    g_assert_cmphex(vid_pci, ==, 0x1b36);

    femu_enable(&c, pdev, &qs->alloc);
    femu_create_io_queues(&c);
    femu_enable(&c_pr, pdev_pr, &qs->alloc);
    femu_create_io_queues(&c_pr);

    id_buf = guest_alloc(&qs->alloc, 4096);
    wbuf = guest_alloc(&qs->alloc, 16384);
    rbuf = guest_alloc(&qs->alloc, 16384);

    cmd.opcode = NVME_ADM_CMD_IDENTIFY;
    cmd.dptr.prp1 = cpu_to_le64(id_buf);
    cmd.cdw10 = cpu_to_le32(1); /* Identify Controller */
    g_assert_cmphex(FEMU_SC(femu_admin(&c, &cmd)), ==, NVME_SUCCESS);
    vid_id = qtest_readw(qts, id_buf);
    g_assert_cmphex(vid_id, ==, 0x1b36);

    /* Write and read back pages exercising write-buffer reuse & read cache. */
    qtest_memset(qts, wbuf, 0x3c, 4096);
    for (uint64_t p = 0; p < 8; p++) {
        g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, p * 8, wbuf)),
                        ==, NVME_SUCCESS);
    }
    qtest_memset(qts, wbuf, 0x69, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_WRITE, 0, wbuf)),
                    ==, NVME_SUCCESS);
    qtest_memset(qts, rbuf, 0, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&c, NVME_CMD_READ, 0, rbuf)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, rbuf), ==, 0x69);

    /* Exercise parallel_read_kib device on NS 1. */
    g_assert_cmphex(FEMU_SC(femu_rw(&c_pr, NVME_CMD_WRITE, 0, wbuf)),
                    ==, NVME_SUCCESS);
    qtest_memset(qts, rbuf, 0, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&c_pr, NVME_CMD_READ, 0, rbuf)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, rbuf), ==, 0x69);

    guest_free(&qs->alloc, rbuf);
    guest_free(&qs->alloc, wbuf);
    guest_free(&qs->alloc, id_buf);
    femu_queue_free(&c_pr, &c_pr.io);
    femu_disable(&c_pr);
    femu_queue_free(&c, &c.io);
    femu_disable(&c);
    g_free(pdev_pr);
    g_free(pdev);
    qtest_pc_shutdown(qs);
}

void femu_test_props_fdp_streams(void *obj, void *data, QGuestAllocator *alloc)
{
    QOSState *qs;
    QTestState *qts;
    QPCIDevice *d_fdp, *d_str;
    FemuCtrlState c_fdp = { 0 }, c_str = { 0 };
    uint64_t wbuf, rbuf;

    qs = qtest_pc_boot(
        "-M q35 "
        "-device femu-subsys,id=subp0,nqn=subp0,fdp=on,fdp.nruh=4 "
        "-device femu,id=pf0,addr=4,subsys=subp0,femu_mode=1,devsz_mb=4,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,"
        "pls_per_lun=1,luns_per_ch=2,nchs=2,fdp_wear_scan=4 "
        "-device femu,id=ps0,addr=5,femu_mode=1,devsz_mb=4,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,"
        "pls_per_lun=1,luns_per_ch=2,nchs=2,streams=on,streams_lru=on");
    qts = qs->qts;
    d_fdp = qpci_device_find(qs->pcibus, QPCI_DEVFN(4, 0));
    d_str = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    g_assert_nonnull(d_fdp);
    g_assert_nonnull(d_str);

    femu_enable(&c_fdp, d_fdp, &qs->alloc);
    femu_create_io_queues(&c_fdp);
    femu_enable(&c_str, d_str, &qs->alloc);
    femu_create_io_queues(&c_str);

    wbuf = guest_alloc(&qs->alloc, 4096);
    rbuf = guest_alloc(&qs->alloc, 4096);
    qtest_memset(qts, wbuf, 0xa1, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&c_fdp, NVME_CMD_WRITE, 0, wbuf)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_rw(&c_fdp, NVME_CMD_READ, 0, rbuf)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, rbuf), ==, 0xa1);

    qtest_memset(qts, wbuf, 0xb2, 4096);
    g_assert_cmphex(FEMU_SC(femu_rw(&c_str, NVME_CMD_WRITE, 0, wbuf)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(FEMU_SC(femu_rw(&c_str, NVME_CMD_READ, 0, rbuf)),
                    ==, NVME_SUCCESS);
    g_assert_cmphex(qtest_readb(qts, rbuf), ==, 0xb2);

    guest_free(&qs->alloc, rbuf);
    guest_free(&qs->alloc, wbuf);
    femu_queue_free(&c_str, &c_str.io);
    femu_disable(&c_str);
    femu_queue_free(&c_fdp, &c_fdp.io);
    femu_disable(&c_fdp);
    g_free(d_str);
    g_free(d_fdp);
    qtest_pc_shutdown(qs);
}

void femu_test_props_modes(void *obj, void *data, QGuestAllocator *alloc)
{
    QOSState *qs;
    QPCIDevice *d_oc, *d_csd, *d_kv;
    FemuCtrlState c_oc = { 0 }, c_csd = { 0 }, c_kv = { 0 };
    uint64_t id_buf;
    NvmeCmd cmd = { 0 };

    qs = qtest_pc_boot(
        "-M q35 "
        "-device femu,id=poc0,addr=4,femu_mode=0,devsz_mb=64,lver=1,"
        "lmetasize=16 "
        "-device femu,id=pcsd0,addr=5,femu_mode=4,devsz_mb=4,fdm_size=16,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,"
        "pls_per_lun=1,luns_per_ch=2,nchs=2,csd_stage_mbps=2000 "
        "-device femu,id=pkv0,addr=6,femu_mode=5,devsz_mb=4,"
        "secsz=512,secs_per_pg=8,pgs_per_blk=16,blks_per_pl=40,"
        "pls_per_lun=1,luns_per_ch=2,nchs=2,kv_index=lsm,kv_lsm_paced=on,"
        "kv_lsm_admit=on,kv_lsm_bloom=on,kv_lsm_cache=on");
    d_oc = qpci_device_find(qs->pcibus, QPCI_DEVFN(4, 0));
    d_csd = qpci_device_find(qs->pcibus, QPCI_DEVFN(5, 0));
    d_kv = qpci_device_find(qs->pcibus, QPCI_DEVFN(6, 0));
    g_assert_nonnull(d_oc);
    g_assert_nonnull(d_csd);
    g_assert_nonnull(d_kv);

    id_buf = guest_alloc(&qs->alloc, 4096);
    cmd.opcode = NVME_ADM_CMD_IDENTIFY;
    cmd.dptr.prp1 = cpu_to_le64(id_buf);
    cmd.cdw10 = cpu_to_le32(1);

    femu_enable(&c_oc, d_oc, &qs->alloc);
    g_assert_cmphex(FEMU_SC(femu_admin(&c_oc, &cmd)), ==, NVME_SUCCESS);
    femu_disable(&c_oc);

    femu_enable(&c_csd, d_csd, &qs->alloc);
    g_assert_cmphex(FEMU_SC(femu_admin(&c_csd, &cmd)), ==, NVME_SUCCESS);
    femu_disable(&c_csd);

    femu_enable_csi(&c_kv, d_kv, &qs->alloc);
    g_assert_cmphex(FEMU_SC(femu_admin(&c_kv, &cmd)), ==, NVME_SUCCESS);
    femu_disable(&c_kv);

    guest_free(&qs->alloc, id_buf);
    g_free(d_kv);
    g_free(d_csd);
    g_free(d_oc);
    qtest_pc_shutdown(qs);
}
