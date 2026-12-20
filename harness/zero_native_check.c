/* Optional native cross-check of zero/cap_gate.hex on real x86-64 (or Rosetta 2):
 *   zig cc -target x86_64-macos -O2 harness/zero_native_check.c -o /tmp/zcheck && arch -x86_64 /tmp/zcheck zero/cap_gate.hex
 *   zig cc -target x86_64-linux-musl -O2 harness/zero_native_check.c -o /tmp/zcheck && /tmp/zcheck zero/cap_gate.hex */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

static int32_t ref(uint64_t x) {
  if (x >> 18) return -13;
  uint32_t held = x & 0xff, needed = (x >> 8) & 0xff;
  if (needed == 0 || (held & needed) != needed) return -13;
  if (((x >> 16) & 3) == 3) return -1;
  return 0;
}

int main(int argc, char **argv) {
  FILE *f = fopen(argc > 1 ? argv[1] : "zero/cap_gate.hex", "r");
  if (!f) { perror("open"); return 2; }
  uint8_t code[256]; size_t n = 0; char line[512];
  while (fgets(line, sizeof line, f)) {
    if (line[0] == ';') continue;
    for (char *p = line; *p; ) {
      unsigned v; int used;
      if (sscanf(p, " %2x%n", &v, &used) == 1) { code[n++] = (uint8_t)v; p += used; } else break;
    }
  }
  fclose(f);
  void *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  memcpy(m, code, n);
  if (mprotect(m, 4096, PROT_READ | PROT_EXEC)) { perror("mprotect"); return 2; }
  int32_t (*gate)(uint64_t) = (int32_t (*)(uint64_t))m;
  unsigned long checked = 0, bad = 0;
  for (uint64_t x = 0; x < (1u << 18); x++, checked++) if (gate(x) != ref(x)) bad++;
  for (int b = 18; b < 64; b++) for (uint64_t lo = 0; lo < 4; lo++) {
    uint64_t x = (1ull << b) | 0x30303ull | lo; checked++; if (gate(x) != ref(x)) bad++;
  }
  printf("cap_gate native: %zu bytes, %lu inputs, %lu mismatches\n", n, checked, bad);
  return bad ? 1 : 0;
}
