// SPDX-License-Identifier: MIT
// Diagnostic tool: load the devauth TA with its RPMB listener, generate a
// token with 0x2020, and verify it with 0x200b.
//
// Usage:
//   test_auth UID_HEX [META_HEX] [CHALLENGE_HEX] [DEVAUTH_MBN]
//
// Note: the tool registers QTEE listener 0x2000 itself, so stop
// uke-pogo-auth.service before running it.
#include "protocol.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <sys/utsname.h>
#include <vector>
using namespace uke_pogo_auth;

static std::vector<uint8_t> unhex(const std::string &s) {
    if (s.size() % 2) throw std::runtime_error("odd hex length");
    std::vector<uint8_t> out(s.size() / 2);
    for (size_t i = 0; i < out.size(); i++)
        out[i] = uint8_t(std::stoul(s.substr(2 * i, 2), nullptr, 16));
    return out;
}

static std::vector<uint8_t> read_file(const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + path);
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(f), {});
}

static std::string hex(const std::vector<uint8_t> &v) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (uint8_t b : v) { out += digits[b >> 4]; out += digits[b & 15]; }
    return out;
}

static std::vector<uint8_t> random_bytes(size_t n) {
    std::ifstream f("/dev/urandom", std::ios::binary);
    if (!f) throw std::runtime_error("cannot open /dev/urandom");
    std::vector<uint8_t> out(n);
    f.read(reinterpret_cast<char *>(out.data()), std::streamsize(n));
    if (!f) throw std::runtime_error("short read from /dev/urandom");
    return out;
}

static std::string kernel_release() {
    struct utsname u{};
    if (uname(&u)) throw std::runtime_error("uname failed");
    return u.release;
}

static void make_payload(std::vector<uint8_t> &payload, const std::string &uid,
                         const std::string &meta, const std::vector<uint8_t> &challenge,
                         const std::vector<uint8_t> *token) {
    payload.assign(4096, 0);
    if (uid.size() != 32 || meta.size() != 8 || challenge.size() != 16)
        throw std::runtime_error("invalid uid/meta/challenge length");
    std::memcpy(payload.data(), uid.data(), 32);
    std::memcpy(payload.data() + 32, meta.data(), 8);
    std::memcpy(payload.data() + 40, challenge.data(), 16);
    if (token) {
        std::string t = hex(*token);
        std::memcpy(payload.data() + 56, t.data(), 32);
    }
}

int main(int argc, char **argv) {
    try {
        if (argc < 2) {
            std::fprintf(stderr, "usage: %s UID_HEX [META_HEX] [CHALLENGE_HEX] [DEVAUTH_MBN]\n", argv[0]);
            return 2;
        }
        std::string uid = argv[1];
        std::string meta = argc > 2 ? argv[2] : "00000002";
        std::vector<uint8_t> challenge = argc > 3 ? unhex(argv[3]) : random_bytes(16);
        std::string image_path = argc > 4 ? argv[4] :
            "/usr/lib/firmware/" + kernel_release() + "/qcom/uke/pogo-auth/devauth.mbn";
        auto image = read_file(image_path);
        TeeTransport transport(std::span<const unsigned char>(image.data(), image.size()));

        std::vector<uint8_t> payload;
        std::vector<uint8_t> out(4096);
        uint32_t status = 0, length = 0;
        size_t out_size = 0;
        make_payload(payload, uid, meta, challenge, nullptr);
        transport.raw(0x2020, payload.data(), status, length, out.data(), out_size);
        std::vector<uint8_t> token(out.begin(), out.begin() + std::min<size_t>(out_size, 16));
        std::printf("GEN 0x2020 status=0x%08x len=%u token=%s\n",
                    status, length, hex(token).c_str());
        if (status != 0 && status != 0xaa00000du) return 1;
        if (out_size < 16) { std::fprintf(stderr, "no token returned\n"); return 1; }

        make_payload(payload, uid, meta, challenge, &token);
        transport.raw(0x200b, payload.data(), status, length, out.data(), out_size);
        std::printf("VERIFY 0x200b status=0x%08x len=%u\n", status, length);
        return status == 0 ? 0 : 1;
    } catch (const std::exception &e) {
        std::fprintf(stderr, "test_auth: %s\n", e.what());
        return 1;
    }
}
