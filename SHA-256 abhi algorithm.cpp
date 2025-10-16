#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <iomanip>
#include <cstdint>
#include <array>
#include <string>

static constexpr uint32_t const_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

struct SHA256 {
    std::array<uint32_t, 8> round_words{};
    std::array<uint8_t, 64> data_chunk{};
    uint32_t expanded_bits = 0;
    uint64_t total_bits = 0;

    SHA256() { reset(); }

    static inline uint32_t ror(uint32_t x, uint32_t n) {
        return (x >> n) | (x << (32 - n));
    }

    void reset() {
        round_words[0] = 0x6a09e667u;
        round_words[1] = 0xbb67ae85u;
        round_words[2] = 0x3c6ef372u;
        round_words[3] = 0xa54ff53au;
        round_words[4] = 0x510e527fu;
        round_words[5] = 0x9b05688cu;
        round_words[6] = 0x1f83d9abu;
        round_words[7] = 0x5be0cd19u;
        expanded_bits = 0;
        total_bits = 0;
    }

    void take(const uint8_t* p, size_t n) {
        size_t i = 0;
        while (i < n) {
            data_chunk[expanded_bits++] = p[i++];
            if (expanded_bits == 64) {
                step();
                total_bits += 512;
                expanded_bits = 0;
            }
        }
    }

    void finish(uint8_t digest_buf[32]) {
        total_bits += static_cast<uint64_t>(expanded_bits) * 8ull;
        data_chunk[expanded_bits++] = 0x80;
        if (expanded_bits > 56) {
            while (expanded_bits < 64) data_chunk[expanded_bits++] = 0x00;
            step();
            expanded_bits = 0;
        }
        while (expanded_bits < 56) data_chunk[expanded_bits++] = 0x00;
        int j = 7;
        while (j >= 0) {
            data_chunk[expanded_bits++] = static_cast<uint8_t>((total_bits >> (j * 8)) & 0xFF);
            --j;
        }
        step();
        int k = 0;
        while (k < 8) {
            digest_buf[k * 4 + 0] = static_cast<uint8_t>((round_words[k] >> 24) & 0xFF);
            digest_buf[k * 4 + 1] = static_cast<uint8_t>((round_words[k] >> 16) & 0xFF);
            digest_buf[k * 4 + 2] = static_cast<uint8_t>((round_words[k] >> 8) & 0xFF);
            digest_buf[k * 4 + 3] = static_cast<uint8_t>((round_words[k]) & 0xFF);
            ++k;
        }
    }

    void step() {
        uint32_t schedule[64];
        int i = 0;
        while (i < 16) {
            schedule[i] =
                (static_cast<uint32_t>(data_chunk[i * 4 + 0]) << 24) |
                (static_cast<uint32_t>(data_chunk[i * 4 + 1]) << 16) |
                (static_cast<uint32_t>(data_chunk[i * 4 + 2]) << 8)  |
                (static_cast<uint32_t>(data_chunk[i * 4 + 3]));
            ++i;
        }
        while (i < 64) {
            uint32_t s0 = ror(schedule[i - 15], 7) ^ ror(schedule[i - 15], 18) ^ (schedule[i - 15] >> 3);
            uint32_t s1 = ror(schedule[i - 2], 17) ^ ror(schedule[i - 2], 19) ^ (schedule[i - 2] >> 10);
            schedule[i] = schedule[i - 16] + s0 + schedule[i - 7] + s1;
            ++i;
        }

        uint32_t reg0 = round_words[0];
        uint32_t reg1 = round_words[1];
        uint32_t reg2 = round_words[2];
        uint32_t reg3 = round_words[3];
        uint32_t reg4 = round_words[4];
        uint32_t reg5 = round_words[5];
        uint32_t reg6 = round_words[6];
        uint32_t reg7 = round_words[7];

        i = 0;
        while (i < 64) {
            uint32_t s1 = ror(reg4, 6) ^ ror(reg4, 11) ^ ror(reg4, 25);
            uint32_t ch = (reg4 & reg5) ^ ((~reg4) & reg6);
            uint32_t mix_val1 = reg7 + s1 + ch + const_k[i] + schedule[i];
            uint32_t s0 = ror(reg0, 2) ^ ror(reg0, 13) ^ ror(reg0, 22);
            uint32_t maj = (reg0 & reg1) ^ (reg0 & reg2) ^ (reg1 & reg2);
            uint32_t mix_val2 = s0 + maj;

            reg7 = reg6;
            reg6 = reg5;
            reg5 = reg4;
            reg4 = reg3 + mix_val1;
            reg3 = reg2;
            reg2 = reg1;
            reg1 = reg0;
            reg0 = mix_val1 + mix_val2;
            ++i;
        }

        round_words[0] += reg0;
        round_words[1] += reg1;
        round_words[2] += reg2;
        round_words[3] += reg3;
        round_words[4] += reg4;
        round_words[5] += reg5;
        round_words[6] += reg6;
        round_words[7] += reg7;
    }
};

std::string sha256_file(std::ifstream& f) {
    SHA256 h;
    std::vector<uint8_t> buf(1024);
    while (f.read(reinterpret_cast<char*>(buf.data()), buf.size())) {
        h.take(buf.data(), buf.size());
    }
    h.take(buf.data(), static_cast<size_t>(f.gcount()));
    uint8_t digest_buf[32];
    h.finish(digest_buf);
    std::ostringstream s;
    int i = 0;
    while (i < 32) {
        s << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(digest_buf[i]);
        ++i;
    }
    return s.str();
}

int main() {
    std::ifstream f("abhi256.txt", std::ios::binary);
    if (!f) {
        std::cout << "file not available\n";
        return 1;
    }
    std::string h = sha256_file(f);
    std::cout << "hash value -> " << h << "\n";
    return 0;
}
