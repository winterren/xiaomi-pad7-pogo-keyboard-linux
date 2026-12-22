// SPDX-License-Identifier: MIT
#pragma once
// RPMB listener (QTEE service 0x2000) for the Uke devauth TA.
// The TA reads its RPMB-stored offline master key through this listener.
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <span>
#include <string_view>
#include <MinkCom.h>
#include <object.h>
extern "C" {
#include "rpmb.h"
#include "rpmb_service.h"
#include "rpmb_logging.h"
}
namespace uke_pogo_auth {
class RpmbListener {
public:
    static constexpr uint32_t kServiceId = 0x2000;
    static constexpr size_t kBufferSize = 24576; // >= TZ_MAX_BUF_LEN and 4K aligned

private:
    std::atomic<int> refs_{1};
    Object register_obj_ = Object_NULL;
    Object mem_obj_ = Object_NULL;
    uint8_t *buffer_ = nullptr;
    size_t buffer_size_ = 0;
    std::mutex lock_;
    rpmb_init_info_t info_{};
    bool initialised_ = false;
    int init_status_ = -1;

    static void put32(uint8_t *p, uint32_t v) {
        for (unsigned i = 0; i < 4; i++) p[i] = uint8_t(v >> (8 * i));
    }
    static uint32_t get32(const uint8_t *p) {
        return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
    }
    static bool range(size_t offset, size_t bytes, size_t size) {
        return offset <= size && bytes <= size - offset;
    }
    int ensure_device() {
        if (!initialised_) {
            init_status_ = rpmb_init(&info_);
            initialised_ = true;
            std::fprintf(stderr, "[rpmb] init status=%d size=%u rel_wr=%u dev_type=%u\n",
                         init_status_, init_status_ ? 0u : info_.size,
                         init_status_ ? 0u : info_.rel_wr_count,
                         init_status_ ? 0u : info_.dev_type);
        }
        return init_status_;
    }
    int handle_init(uint8_t *buf, size_t len) {
        if (len < sizeof(tz_sd_device_init_req_t)) return -1;
        auto *req = reinterpret_cast<tz_sd_device_init_req_t *>(buf);
        uint32_t cmd_id = req->cmd_id, version = req->version;
        int status = ensure_device();
        std::fprintf(stderr, "[rpmb] cmd=0x101 init version=%u status=%d\n", version, status);
        if (version == RPMB_LSTNR_VERSION_1) {
            tz_sd_device_init_res_t r{};
            r.cmd_id = cmd_id; r.version = RPMB_LSTNR_VERSION_1; r.status = status;
            r.num_sectors = status ? 0 : info_.size;
            r.rel_wr_count = status ? 0 : info_.rel_wr_count;
            if (len < sizeof r) return -1;
            std::memcpy(buf, &r, sizeof r);
        } else {
            tz_sd_device_init_res_v02_t r{};
            r.cmd_id = cmd_id; r.version = RPMB_LSTNR_VERSION_2; r.status = status;
            r.num_sectors = status ? 0 : info_.size;
            r.rel_wr_count = status ? 0 : info_.rel_wr_count;
            r.dev_type = status ? 0 : info_.dev_type;
            if (len < sizeof r) return -1;
            std::memcpy(buf, &r, sizeof r);
        }
        return 0;
    }
    int handle_read(uint8_t *buf, size_t len) {
        if (len < sizeof(tz_rpmb_rw_req_t)) return -1;
        tz_rpmb_rw_req_t req{};
        std::memcpy(&req, buf, sizeof req);
        if (ensure_device()) { std::fprintf(stderr, "[rpmb] read: no device\n"); return -1; }
        const size_t header = sizeof(tz_rpmb_rw_res_t);
        const size_t data_bytes = size_t(req.num_sectors) * RPMB_BLK_SIZE;
        const size_t req_bytes = size_t(req.num_sectors) * RPMB_BLK_SIZE;
        if (!req.num_sectors || header + data_bytes > len ||
            req.req_buff_offset > len || !range(req.req_buff_offset, req_bytes, len)) {
            std::fprintf(stderr, "[rpmb] read: bad geometry sectors=%u off=%u len=%zu\n",
                         req.num_sectors, req.req_buff_offset, len);
            return -1;
        }
        std::fprintf(stderr, "[rpmb] cmd=0x102 read sectors=%u off=%u\n",
                     req.num_sectors, req.req_buff_offset);
        tz_rpmb_rw_res_t res{};
        res.cmd_id = req.cmd_id; res.version = req.version; res.res_buff_offset = header;
        uint32_t resp_len = 0;
        std::memcpy(buf + header, buf + req.req_buff_offset, req_bytes);
        int status = rpmb_read(reinterpret_cast<uint32_t *>(buf + header), req.num_sectors,
                               reinterpret_cast<uint32_t *>(buf + header), &resp_len);
        res.status = status;
        res.res_buff_len = status ? 0 : resp_len;
        std::memcpy(buf, &res, sizeof res);
        std::fprintf(stderr, "[rpmb] read result status=%d bytes=%u\n", status, resp_len);
        return 0;
    }
    int handle_write(uint8_t *buf, size_t len) {
        if (len < sizeof(tz_rpmb_rw_req_t)) return -1;
        tz_rpmb_rw_req_t req{};
        std::memcpy(&req, buf, sizeof req);
        if (ensure_device()) { std::fprintf(stderr, "[rpmb] write: no device\n"); return -1; }
        const size_t header = sizeof(tz_rpmb_rw_res_t);
        const size_t data_bytes = size_t(req.num_sectors) * RPMB_BLK_SIZE;
        if (!req.num_sectors || header + data_bytes > len ||
            req.req_buff_offset > len || !range(req.req_buff_offset, data_bytes, len)) {
            std::fprintf(stderr, "[rpmb] write: bad geometry sectors=%u off=%u len=%zu\n",
                         req.num_sectors, req.req_buff_offset, len);
            return -1;
        }
        std::fprintf(stderr, "[rpmb] cmd=0x103 write sectors=%u off=%u rel=%u\n",
                     req.num_sectors, req.req_buff_offset, req.rel_wr_count);
        tz_rpmb_rw_res_t res{};
        res.cmd_id = req.cmd_id; res.version = req.version; res.res_buff_offset = header;
        uint32_t resp_len = 0;
        std::memcpy(buf + header, buf + req.req_buff_offset, data_bytes);
        int status = rpmb_write(reinterpret_cast<uint32_t *>(buf + header), req.num_sectors,
                                reinterpret_cast<uint32_t *>(buf + header), &resp_len,
                                req.rel_wr_count ? req.rel_wr_count : 1);
        res.status = status;
        res.res_buff_len = status ? 0 : resp_len;
        std::memcpy(buf, &res, sizeof res);
        std::fprintf(stderr, "[rpmb] write result status=%d bytes=%u\n", status, resp_len);
        return 0;
    }
    int handle_partition(uint8_t *buf, size_t len) {
        if (len < sizeof(tz_sd_rpmb_partition_req_t)) return -1;
        tz_sd_rpmb_partition_req_t req{};
        std::memcpy(&req, buf, sizeof req);
        std::fprintf(stderr, "[rpmb] cmd=0x104 partition version=0x%x dev=%u\n",
                     req.version, req.dev_id);
        tz_sd_rpmb_partition_rsp_t res{};
        res.cmd_id = req.cmd_id; res.status = uint32_t(-1);
        res.num_partitions = 0; res.rsp_buff_offset = sizeof res;
        if (len < sizeof res) return -1;
        std::memcpy(buf, &res, sizeof res);
        return 0;
    }
    int dispatch_locked() {
        if (!buffer_ || buffer_size_ < 4) return -1;
        uint8_t *buf = buffer_;
        size_t len = buffer_size_;
        uint32_t cmd = get32(buf);
        switch (cmd) {
        case TZ_CM_CMD_RPMB_INIT: return handle_init(buf, len);
        case TZ_CM_CMD_RPMB_READ: return handle_read(buf, len);
        case TZ_CM_CMD_RPMB_WRITE: return handle_write(buf, len);
        case TZ_CM_CMD_RPMB_PARTITION: return handle_partition(buf, len);
        default:
            std::fprintf(stderr, "[rpmb] unknown cmd=0x%x\n", cmd);
            return -1;
        }
    }
    static int listener_invoke(ObjectCxt ctx, ObjectOp op, ObjectArg *args, ObjectCounts counts) {
        auto *self = static_cast<RpmbListener *>(ctx);
        switch (ObjectOp_methodID(op)) {
        case Object_OP_release:
            self->refs_.fetch_sub(1, std::memory_order_acq_rel);
            return Object_OK;
        case Object_OP_retain:
            self->refs_.fetch_add(1, std::memory_order_acq_rel);
            return Object_OK;
        case 0: { // IListenerCBO_request
            if (counts != ObjectCounts_pack(0, 2, 0, 4)) return Object_ERROR_INVALID;
            std::lock_guard<std::mutex> guard(self->lock_);
            int rc = self->dispatch_locked();
            // Output buffers: embeddedBufOffsets (a[0].b) and is64 (a[1].b).
            if (args[0].b.ptr && args[0].b.size) std::memset(args[0].b.ptr, 0, args[0].b.size);
            if (args[1].b.ptr && args[1].b.size >= 4) {
                uint32_t zero = 0;
                std::memcpy(args[1].b.ptr, &zero, sizeof zero);
            }
            for (unsigned i = 0; i < 4; i++) args[2 + i].o = Object_NULL;
            return rc == 0 ? Object_OK : Object_ERROR;
        }
        case 1: // IListenerCBO_wait
            if (counts != ObjectCounts_pack(0, 0, 0, 0)) return Object_ERROR_INVALID;
            return Object_OK;
        default:
            return Object_ERROR_INVALID;
        }
    }

public:
    RpmbListener() = default;
    RpmbListener(const RpmbListener &) = delete;
    RpmbListener &operator=(const RpmbListener &) = delete;

    bool register_service(Object root, Object client) {
        rpmb_log_init();
        uint32_t uid = 87; // CRegisterListenerCBO_UID
        ObjectArg open_args[2]{};
        open_args[0].bi = {&uid, sizeof uid};
        open_args[1].o = Object_NULL;
        int rc = Object_invoke(client, 0, open_args, ObjectCounts_pack(1, 0, 0, 1));
        if (rc || Object_isNull(open_args[1].o)) {
            std::fprintf(stderr, "[rpmb] open listener registrar failed rc=%d\n", rc);
            return false;
        }
        register_obj_ = open_args[1].o;

        rc = MinkCom_getMemoryObject(root, kBufferSize, &mem_obj_);
        if (rc || Object_isNull(mem_obj_)) {
            std::fprintf(stderr, "[rpmb] get memory object failed rc=%d\n", rc);
            return false;
        }
        void *addr = nullptr;
        size_t len = 0;
        rc = MinkCom_getMemoryObjectInfo(mem_obj_, &addr, &len);
        if (rc || !addr || len < TZ_MAX_BUF_LEN) {
            std::fprintf(stderr, "[rpmb] memory object info failed rc=%d addr=%p len=%zu\n", rc, addr, len);
            return false;
        }
        buffer_ = static_cast<uint8_t *>(addr);
        buffer_size_ = len;
        std::memset(buffer_, 0, buffer_size_);

        Object cbo{listener_invoke, this};
        uint32_t listener_id = kServiceId;
        ObjectArg reg_args[3]{};
        reg_args[0].bi = {&listener_id, sizeof listener_id};
        reg_args[1].o = cbo;
        reg_args[2].o = mem_obj_;
        rc = Object_invoke(register_obj_, 0, reg_args, ObjectCounts_pack(1, 0, 2, 0));
        if (rc) {
            std::fprintf(stderr, "[rpmb] register 0x2000 failed rc=%d\n", rc);
            return false;
        }
        std::fprintf(stderr, "[rpmb] registered listener 0x2000 buf=%p len=%zu\n", buffer_, buffer_size_);
        return true;
    }

    ~RpmbListener() {
        // Leave registered objects to process teardown; do not free memory still mapped by QTEE.
    }
};
} // namespace uke_pogo_auth
