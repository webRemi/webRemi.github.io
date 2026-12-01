typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned long size_t;

extern int read_file(const char *name, char *buf, int max);
extern double now(void);
extern void status(double t, double wn);

static char out_buf[16384];
static int out_len;
static char argv_buf[1024];
static char file_buf[262144];
static char item[500];

__attribute__((export_name("output_ptr"))) char *output_ptr(void) { return out_buf; }
__attribute__((export_name("argv_ptr"))) char *argv_ptr(void) { return argv_buf; }

static size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static int strcmp(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return (u8)*a - (u8)*b; }
static void *memcpy(void *d, const void *s, size_t n) { u8 *p = d; const u8 *q = s; while (n--) *p++ = *q++; return d; }
static void *memset(void *d, int c, size_t n) { u8 *p = d; while (n--) *p++ = (u8)c; return d; }
static void emit(const char *s) { while (*s && out_len < (int)sizeof(out_buf) - 1) out_buf[out_len++] = *s++; out_buf[out_len] = 0; }
static void puts(const char *s) { emit(s); emit("\n"); }

static const char HEX[] = "0123456789abcdef";
static char hexout[129];
static char *to_hex(const u8 *d, int n) { for (int i = 0; i < n; i++) { hexout[2*i] = HEX[d[i] >> 4]; hexout[2*i+1] = HEX[d[i] & 15]; } hexout[2*n] = 0; return hexout; }

#define ROL(x,n) (((x) << (n)) | ((x) >> (32 - (n))))
#define ROR(x,n) (((x) >> (n)) | ((x) << (32 - (n))))
#define ROR64(x,n) (((x) >> (n)) | ((x) << (64 - (n))))

static u8 blk[256];

static int pad_le(const u8 *m, int len, int bs, int lenbytes, int be) {
  int total = ((len + 1 + lenbytes + bs - 1) / bs) * bs;
  memset(blk, 0, total);
  memcpy(blk, m, len);
  blk[len] = 0x80;
  u64 bits = (u64)len * 8;
  for (int i = 0; i < 8; i++) {
    if (be) blk[total - 1 - i] = (u8)(bits >> (8 * i));
    else blk[total - lenbytes + i] = (u8)(bits >> (8 * i));
  }
  return total;
}

static void md4(const u8 *m, int len, u8 *out) {
  u32 h[4] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
  int total = pad_le(m, len, 64, 8, 0);
  for (int off = 0; off < total; off += 64) {
    u32 x[16];
    for (int i = 0; i < 16; i++) x[i] = blk[off+4*i] | blk[off+4*i+1] << 8 | blk[off+4*i+2] << 16 | (u32)blk[off+4*i+3] << 24;
    u32 a = h[0], b = h[1], c = h[2], d = h[3];
    static const int s1[4] = {3,7,11,19}, s2[4] = {3,5,9,13}, s3[4] = {3,9,11,15};
    static const int o3[16] = {0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15};
    for (int i = 0; i < 16; i++) { u32 t = a + ((b & c) | (~b & d)) + x[i]; t = ROL(t, s1[i%4]); a = d; d = c; c = b; b = t; }
    for (int i = 0; i < 16; i++) { int k = (i%4)*4 + i/4; u32 t = a + ((b & c) | (b & d) | (c & d)) + x[k] + 0x5a827999; t = ROL(t, s2[i%4]); a = d; d = c; c = b; b = t; }
    for (int i = 0; i < 16; i++) { u32 t = a + (b ^ c ^ d) + x[o3[i]] + 0x6ed9eba1; t = ROL(t, s3[i%4]); a = d; d = c; c = b; b = t; }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
  }
  for (int i = 0; i < 16; i++) out[i] = (u8)(h[i/4] >> (8 * (i%4)));
}

static void md5(const u8 *m, int len, u8 *out) {
  static const u32 K[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
    0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
    0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
    0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
    0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
    0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391};
  static const int S[64] = {7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
    4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21};
  u32 h[4] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
  int total = pad_le(m, len, 64, 8, 0);
  for (int off = 0; off < total; off += 64) {
    u32 x[16];
    for (int i = 0; i < 16; i++) x[i] = blk[off+4*i] | blk[off+4*i+1] << 8 | blk[off+4*i+2] << 16 | (u32)blk[off+4*i+3] << 24;
    u32 a = h[0], b = h[1], c = h[2], d = h[3];
    for (int i = 0; i < 64; i++) {
      u32 f; int g;
      if (i < 16) { f = (b & c) | (~b & d); g = i; }
      else if (i < 32) { f = (d & b) | (~d & c); g = (5*i + 1) % 16; }
      else if (i < 48) { f = b ^ c ^ d; g = (3*i + 5) % 16; }
      else { f = c ^ (b | ~d); g = (7*i) % 16; }
      u32 t = d; d = c; c = b;
      u32 s = a + f + K[i] + x[g];
      b = b + ROL(s, S[i]); a = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
  }
  for (int i = 0; i < 16; i++) out[i] = (u8)(h[i/4] >> (8 * (i%4)));
}

static void sha1(const u8 *m, int len, u8 *out) {
  u32 h[5] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
  int total = pad_le(m, len, 64, 8, 1);
  for (int off = 0; off < total; off += 64) {
    u32 w[80];
    for (int i = 0; i < 16; i++) w[i] = (u32)blk[off+4*i] << 24 | blk[off+4*i+1] << 16 | blk[off+4*i+2] << 8 | blk[off+4*i+3];
    for (int i = 16; i < 80; i++) w[i] = ROL(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    u32 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; i++) {
      u32 f, k;
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      u32 t = ROL(a, 5) + f + e + k + w[i];
      e = d; d = c; c = ROL(b, 30); b = a; a = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
  }
  for (int i = 0; i < 20; i++) out[i] = (u8)(h[i/4] >> (24 - 8 * (i%4)));
}

static void sha256(const u8 *m, int len, u8 *out) {
  static const u32 K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
  u32 h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
  int total = pad_le(m, len, 64, 8, 1);
  for (int off = 0; off < total; off += 64) {
    u32 w[64];
    for (int i = 0; i < 16; i++) w[i] = (u32)blk[off+4*i] << 24 | blk[off+4*i+1] << 16 | blk[off+4*i+2] << 8 | blk[off+4*i+3];
    for (int i = 16; i < 64; i++) {
      u32 s0 = ROR(w[i-15], 7) ^ ROR(w[i-15], 18) ^ (w[i-15] >> 3);
      u32 s1 = ROR(w[i-2], 17) ^ ROR(w[i-2], 19) ^ (w[i-2] >> 10);
      w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    u32 a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int i = 0; i < 64; i++) {
      u32 t1 = hh + (ROR(e,6) ^ ROR(e,11) ^ ROR(e,25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
      u32 t2 = (ROR(a,2) ^ ROR(a,13) ^ ROR(a,22)) + ((a & b) ^ (a & c) ^ (b & c));
      hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
  }
  for (int i = 0; i < 32; i++) out[i] = (u8)(h[i/4] >> (24 - 8 * (i%4)));
}

static void sha512(const u8 *m, int len, u8 *out) {
  static const u64 K[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,0x3956c25bf348b538ULL,
    0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,0xd807aa98a3030242ULL,0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL,0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,0x983e5152ee66dfabULL,
    0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL,0x142929670a0e6e70ULL,0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,
    0x53380d139d95b3dfULL,0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,
    0x682e6ff3d6b2b8a3ULL,0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,0xca273eceea26619cULL,
    0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL,0x1b710b35131c471bULL,0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL,0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL};
  u64 h[8] = {0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
              0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL};
  int total = pad_le(m, len, 128, 16, 1);
  for (int off = 0; off < total; off += 128) {
    u64 w[80];
    for (int i = 0; i < 16; i++) { w[i] = 0; for (int j = 0; j < 8; j++) w[i] = w[i] << 8 | blk[off+8*i+j]; }
    for (int i = 16; i < 80; i++) {
      u64 s0 = ROR64(w[i-15], 1) ^ ROR64(w[i-15], 8) ^ (w[i-15] >> 7);
      u64 s1 = ROR64(w[i-2], 19) ^ ROR64(w[i-2], 61) ^ (w[i-2] >> 6);
      w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    u64 a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int i = 0; i < 80; i++) {
      u64 t1 = hh + (ROR64(e,14) ^ ROR64(e,18) ^ ROR64(e,41)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
      u64 t2 = (ROR64(a,28) ^ ROR64(a,34) ^ ROR64(a,39)) + ((a & b) ^ (a & c) ^ (b & c));
      hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
  }
  for (int i = 0; i < 64; i++) out[i] = (u8)(h[i/8] >> (56 - 8 * (i%8)));
}

static u8 dg[64];
static char *convert_to_md4(char *w) { md4((u8 *)w, strlen(w), dg); return to_hex(dg, 16); }
static char *convert_to_halfmd5(char *w) { md5((u8 *)w, strlen(w), dg); return to_hex(dg, 8); }
static char *convert_to_md5(char *w) { md5((u8 *)w, strlen(w), dg); return to_hex(dg, 16); }
static char *convert_to_sha1(char *w) { sha1((u8 *)w, strlen(w), dg); return to_hex(dg, 20); }
static char *convert_to_sha256(char *w) { sha256((u8 *)w, strlen(w), dg); return to_hex(dg, 32); }
static char *convert_to_sha512(char *w) { sha512((u8 *)w, strlen(w), dg); return to_hex(dg, 64); }
static char *convert_to_ntlm(char *w) {
  u8 u[200]; int j = 0;
  for (int i = 0; w[i] && j < 198; i++) { u[j++] = (u8)w[i]; u[j++] = 0; }
  md4(u, j, dg); return to_hex(dg, 16);
}

static char *choice(char *algo, char *word) {
  char *result = 0;
  if (strcmp(algo, "md4") == 0) result = convert_to_md4(word);
  else if (strcmp(algo, "halfmd5") == 0) result = convert_to_halfmd5(word);
  else if (strcmp(algo, "md5") == 0) result = convert_to_md5(word);
  else if (strcmp(algo, "sha1") == 0) result = convert_to_sha1(word);
  else if (strcmp(algo, "sha256") == 0) result = convert_to_sha256(word);
  else if (strcmp(algo, "sha512") == 0) result = convert_to_sha512(word);
  else if (strcmp(algo, "ntlm") == 0) result = convert_to_ntlm(word);
  return result;
}

static int verify_string(char *result, char *hash) { return strcmp(result, hash) == 0; }

static int done;
static double t0;
static double wn;

static void status_cracked(int ans, char *word) {
  if (ans) {
    emit("|>================CRACKED================<|\n");
    emit("|                                         |\n");
    emit("|> "); emit(word); emit("\n");
    puts("|                                         |");
    puts("|>================CRACKED================<|");
    done = 1;
  }
}

static void status_no_cracked(void) {
  puts("|>================XXXXXXX================<|\n"
       "|                                         |\n"
       "|> NOT IN LIST\n"
       "|                                         |\n"
       "|>================XXXXXXX================<|");
}

static void status_time(void) {
  wn += 1;
  if (((u64)wn & 0x3ffff) == 0) {
    status((now() - t0) / 1000.0, wn);
  }
}

static char *extract_file(char *fitem) {
  int n = read_file(fitem, file_buf, sizeof(file_buf) - 1);
  if (n < 0) { puts("Error opening file: No such file or directory"); return 0; }
  file_buf[n] = 0;
  int start = 0, i = 0, last = 0;
  for (i = 0; i < n; i++) if (file_buf[i] == '\n') { if (i > start) last = start; start = i + 1; }
  if (start < n) last = start;
  int k = 0;
  for (i = last; i < n && file_buf[i] != '\n' && k < 499; i++) item[k++] = file_buf[i];
  item[k] = 0;
  return item;
}

static void identify(char *hash) {
  struct hash_points { int md4, halfmd5, md5, sha1, sha256, sha512, blake2s, blake2b, ripemd160, whirlpool, sm3, ntlm; };
  struct hash_points points = {0};
  struct hash_points *ptr = &points;
  size_t size = strlen(hash);
  switch (size) {
    case 16: points.halfmd5++; break;
    case 32: points.md4++; points.md5++; points.ntlm++; break;
    case 40: points.sha1++; points.ripemd160++; break;
    case 64: points.sha256++; points.blake2s++; points.sm3++; break;
    case 128: points.sha512++; points.blake2b++; points.whirlpool++; break;
  }
  if (ptr->md4 >= 1) puts("|=> md4");
  if (ptr->md5 >= 1) puts("|=> md5");
  if (ptr->ntlm >= 1) puts("|=> ntlm");
  if (ptr->halfmd5 >= 1) puts("|=> halfmd5");
  if (ptr->sha1 >= 1) puts("|=> sha1");
  if (ptr->ripemd160 >= 1) puts("|=> ripemd160");
  if (ptr->sha256 >= 1) puts("|=> sha256");
  if (ptr->sm3 >= 1) puts("|=> sm3");
  if (ptr->sha512 >= 1) puts("|=> sha512");
  if (ptr->blake2b >= 1) puts("|=> blake2b");
  if (ptr->whirlpool >= 1) puts("|=> whirlpool");
}

static void dictionary(char *algo, char *hash) {
  char word[500];
  int i = 0;
  while (file_buf[i] && !done) {
    int k = 0;
    while (file_buf[i] && file_buf[i] != '\n') { if (k < 499) word[k++] = file_buf[i]; i++; }
    if (file_buf[i] == '\n') i++;
    word[k] = 0;
    char *result = choice(algo, word);
    int ans = verify_string(result, hash);
    status_cracked(ans, word);
    status_time();
  }
  if (!done) status_no_cracked();
}

static void combinator(char *algo, char *hash, char *w1, int n1, char *w2, int n2) {
  char word[1000];
  int i = 0;
  while (i < n1 && !done) {
    int a = 0;
    while (i < n1 && w1[i] != '\n') { if (a < 499) word[a++] = w1[i]; i++; }
    i++;
    int j = 0;
    while (j < n2 && !done) {
      int b = a;
      while (j < n2 && w2[j] != '\n') { if (b < 999) word[b++] = w2[j]; j++; }
      j++;
      word[b] = 0;
      char *result = choice(algo, word);
      status_cracked(verify_string(result, hash), word);
      status_time();
    }
  }
  if (!done) status_no_cracked();
}

static void brute(int length, int position, char *current, char *algo, char *hash, char *cook) {
  char *alpha_cook = "";
  int cook_size = 0;
  if (strcmp(cook, "lower") == 0) { alpha_cook = "abcdefghijklmnopqrstuvwxyz"; cook_size = 26; }
  else if (strcmp(cook, "upper") == 0) { alpha_cook = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"; cook_size = 26; }
  else if (strcmp(cook, "number") == 0) { alpha_cook = "0123456789"; cook_size = 10; }
  else if (strcmp(cook, "special") == 0) { alpha_cook = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ "; cook_size = 33; }
  else if (strcmp(cook, "full") == 0) { alpha_cook = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ "; cook_size = 95; }
  if (done) return;
  if (position == length) {
    char *result = choice(algo, current);
    int ans = verify_string(result, hash);
    status_cracked(ans, current);
    status_time();
    return;
  }
  for (int i = 0; i < cook_size && !done; i++) {
    current[position] = alpha_cook[i];
    brute(length, position + 1, current, algo, hash, cook);
  }
}

static void cooking(char *algo, char *cook, char *hash) {
  char current[8] = {0};
  int length = 0;
  while (!done && length < 8) {
    brute(length, 0, current, algo, hash, cook);
    length++;
  }
}

static void help_menu(char *name) {
  emit("|> Usage: "); emit(name); emit(" <hash> <wordlist>\n");
  emit("|> Example: "); emit(name); emit(" hash.txt rockyou.txt\n");
  emit("\tOptions:\n"
       "\t\t-h --help help for VaporCrack\n"
       "\t\t-i --identify <hash_file>\n"
       "\t\t-b --brute <hash_file> <cook_mode>\n"
       "\t\t-d --dictionnary <hash_file> <wordlist_file>\n"
       "\t\t-c --combinatory <hash_file> <wordlist_file_1> <wordlist_file_2>\n"
       "\t\t-a --algorithm <md5> | <sha1>\n");
}

static int supported(char *algo) {
  return choice(algo, "") != 0;
}

static char wl2[65536];

__attribute__((export_name("run")))
int run(int argc) {
  char *argv[8] = {0};
  char *p = argv_buf;
  for (int i = 0; i < argc && i < 8; i++) { argv[i] = p; while (*p) p++; p++; }
  out_len = 0; out_buf[0] = 0; done = 0; wn = 0; t0 = now();
  puts(
    "  _                                                              \n"
    "- - _-                            ,- _~.                  ,,   \n"
    "  )-  )   _                      (' /|           _        ||   \n"
    "  )___)  < \\, -_-_   /'\\\\ ,._-_ ((  ||   ,._-_  < \\,  _-_ ||/\\ \n"
    " ~)___)  /-|| || \\\\ || ||  ||   ((  ||    ||    /-|| ||   ||_< \n"
    "  )  )  (( || || || || ||  ||    ( / |    ||   (( || ||   || | \n"
    " /-_/    \\/\\\\ ||-'  \\\\,/   \\\\,    -____-  \\\\,   \\/\\\\ \\\\,/ \\\\,\\\n"
    "              |/                                                 \n"
    "              '                                                 \n"
  );
  puts("|> Starting VaporCrack...");
  char *name = argv[0];
  char *arg = argv[1] ? argv[1] : "";
  if ((argc == 6 && strcmp(arg, "-d") == 0) || (argc == 7 && strcmp(arg, "-c") == 0) || (argc == 6 && strcmp(arg, "-b") == 0)) {
    char *algo = argv[3];
    char *mode = arg[1] == 'd' ? "dictionary" : arg[1] == 'c' ? "combinator" : "brute";
    char *hash = extract_file(argv[4]);
    if (!hash) return 1;
    if (!supported(algo)) { emit("|> Algorithm "); emit(algo); puts(" is not available in the browser build"); return 1; }
    emit("|> Mode: "); emit(mode); emit("\n");
    emit("|> Algorithm: "); emit(algo); emit("\n");
    if (arg[1] == 'b') { emit("|> Cook: "); emit(argv[5]); emit("\n"); }
    puts("|> Cracking...");
    status(0, 0);
    if (arg[1] == 'd') {
      if (read_file(argv[5], file_buf, sizeof(file_buf) - 1) < 0) { puts("Error opening file: No such file or directory"); return 1; }
      dictionary(algo, hash);
    } else if (arg[1] == 'c') {
      int n2 = read_file(argv[6], wl2, sizeof(wl2) - 1);
      int n1 = read_file(argv[5], file_buf, sizeof(file_buf) - 1);
      if (n1 < 0 || n2 < 0) { puts("Error opening file: No such file or directory"); return 1; }
      combinator(algo, hash, file_buf, n1, wl2, n2);
    } else {
      cooking(algo, argv[5], hash);
    }
    status((now() - t0) / 1000.0, wn);
  } else if (argc == 3 && strcmp(arg, "-i") == 0) {
    char *hash = extract_file(argv[2]);
    if (!hash) return 1;
    puts("|> Mode: identify");
    puts("|> Analyzing...");
    identify(hash);
  } else {
    help_menu(name);
  }
  puts("|> Finished");
  return 0;
}
