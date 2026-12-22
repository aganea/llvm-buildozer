// A static-CRT program that allocates with HeapAlloc, for the worker's private heap
// (tests/test_buildozer_private_heap.py). Built /MT without a replacement allocator,
// so its malloc is HeapAlloc on what GetProcessHeap returns.
//
//   private_heap_test <mode> <seed>
//
// Every mode first prints a digest of what the static constructors built, which a
// reset must put back, and then changes it. What it prints depends only on the mode
// and the seed: no addresses, no sizes of the heap as a whole.
#include <windows.h>

#include <malloc.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <atomic>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

static uint64_t fnv(uint64_t h, const void *p, size_t n) {
  const unsigned char *b = static_cast<const unsigned char *>(p);
  for (size_t i = 0; i < n; ++i)
    h = (h ^ b[i]) * 0x100000001b3ull;
  return h;
}

static uint64_t fnv(uint64_t h, uint64_t v) { return fnv(h, &v, sizeof v); }

static int failures = 0;
#define CHECK(c)                                                               \
  do {                                                                         \
    if (!(c)) {                                                                \
      printf("FAILED line %d: %s\n", __LINE__, #c);                            \
      ++failures;                                                              \
    }                                                                          \
  } while (0)

// Built by a static constructor, before the snapshot; jobs change it.
struct Registry {
  std::map<std::string, std::vector<int>> entries;
  std::vector<std::string> names;
  char *buffer;
  size_t buffer_size = 1 << 20;
  bool foreign_freed = false;

  Registry() {
    for (int i = 0; i < 500; ++i) {
      names.push_back("name-" + std::to_string(i) + std::string(i % 37, 'x'));
      entries[names.back()] = std::vector<int>(i % 50, i);
    }
    buffer = static_cast<char *>(malloc(buffer_size));
    for (size_t i = 0; i < buffer_size; ++i)
      buffer[i] = static_cast<char>(i * 7);
    // A block of the process heap, from a system DLL, freed by the program before
    // the snapshot: passed through to the real HeapFree.
    wchar_t *env = GetEnvironmentStringsW();
    foreign_freed = env && HeapSize(GetProcessHeap(), 0, env) != (SIZE_T)-1 &&
                    HeapFree(GetProcessHeap(), 0, env);
  }

  uint64_t digest() const {
    uint64_t h = 0xcbf29ce484222325ull;
    for (auto &n : names)
      h = fnv(h, n.data(), n.size());
    for (auto &e : entries) {
      h = fnv(h, e.first.data(), e.first.size());
      h = fnv(h, e.second.data(), e.second.size() * sizeof(int));
    }
    h = fnv(h, buffer, buffer_size);
    return fnv(h, foreign_freed);
  }

  void change(int seed) {
    names.push_back("job-" + std::to_string(seed));
    names[3] += "changed";
    entries.erase(names[10]);
    entries["new-" + std::to_string(seed)] = std::vector<int>(1000, seed);
    buffer[seed % buffer_size] ^= 0x55;
    buffer = static_cast<char *>(realloc(buffer, buffer_size * 2));
  }
};

static Registry registry;

static bool all_zero(const void *p, size_t n) {
  const unsigned char *b = static_cast<const unsigned char *>(p);
  for (size_t i = 0; i < n; ++i)
    if (b[i])
      return false;
  return true;
}

static uint64_t basic(int seed) {
  uint64_t h = 1;
  // Leaks of every small size, with contents.
  for (int i = 0; i < 2000; ++i) {
    size_t n = (static_cast<size_t>(i) * (seed + 13)) % 5000 + 1;
    char *p = static_cast<char *>(malloc(n));
    memset(p, i & 0xff, n);
    h = fnv(h, p, n);
  }
  // Realloc across sizes, up and down, keeping the contents.
  char *p = static_cast<char *>(malloc(4));
  memcpy(p, "bzhp", 4);
  for (size_t n : {16, 100, 1000, 10000, 100000, 1000000, 10000000, 50, 3, 70000}) {
    p = static_cast<char *>(realloc(p, n));
    CHECK(p != nullptr);
    CHECK(memcmp(p, "bzhp", n < 4 ? n : 4) == 0);
    CHECK(_msize(p) == n);
    if (n > 4)
      memset(p + 4, 0x77, n - 4);
    else
      memcpy(p, "bzhp", n);
    if (n < 4) {
      p = static_cast<char *>(realloc(p, 4));
      memcpy(p, "bzhp", 4);
    }
  }
  free(p);
  // Zeroed blocks where the memory was used: calloc, HEAP_ZERO_MEMORY and _recalloc.
  for (size_t n : {24, 4000, 64 << 10, 300000, 5 << 20}) {
    char *d = static_cast<char *>(malloc(n));
    memset(d, 0xCC, n);
    free(d);
    char *z = static_cast<char *>(calloc(n, 1));
    CHECK(all_zero(z, n));
    free(z);
    d = static_cast<char *>(malloc(n));
    memset(d, 0xCD, n);
    free(d);
    z = static_cast<char *>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n));
    CHECK(z && all_zero(z, n));
    z = static_cast<char *>(HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, z, n * 3));
    CHECK(z && all_zero(z, n * 3));
    HeapFree(GetProcessHeap(), 0, z);
    z = static_cast<char *>(_recalloc(nullptr, n, 1));
    memset(z, 0xEE, n);
    z = static_cast<char *>(_recalloc(z, n * 2, 1));
    CHECK(all_zero(z + n, n));
    free(z);
  }
  // _expand: in place or not at all.
  char *e = static_cast<char *>(malloc(100));
  CHECK(_expand(e, 90) == e);
  free(e);
  // Large blocks: one freed, one leaked, both written all through.
  for (size_t n : {64u << 20, 32u << 20}) {
    char *l = static_cast<char *>(malloc(n));
    CHECK(l != nullptr);
    for (size_t i = 0; i < n; i += 4096)
      l[i] = static_cast<char>(i >> 12);
    h = fnv(h, l[n - 4096]);
    if (n == (64u << 20))
      free(l);
  }
  // The heap walk LLVM's Process::GetMallocUsage does, to its end.
  _HEAPINFO info = {};
  int status, busy = 0;
  while ((status = _heapwalk(&info)) == _HEAPOK)
    busy += info._useflag == _USEDENTRY;
  CHECK(status == _HEAPEND);
  CHECK(busy > 2000);
  CHECK(_heapchk() == _HEAPOK);
  return h;
}

static uint64_t threads(int seed) {
  // Blocks allocated on one thread and freed on another, through a shared list.
  std::mutex m;
  std::vector<void *> handed;
  std::atomic<uint64_t> sum{0};
  std::vector<std::thread> ts;
  for (int t = 0; t < 8; ++t)
    ts.emplace_back([&, t] {
      uint64_t local = 0;
      std::vector<void *> mine;
      for (int i = 0; i < 20000; ++i) {
        size_t n = (static_cast<size_t>(i) * 31 + t * 7 + seed) % 3000 + 1;
        char *p = static_cast<char *>(malloc(n));
        memset(p, t, n);
        local += n;
        if (i % 3 == 0) {
          std::lock_guard<std::mutex> g(m);
          handed.push_back(p);
        } else {
          mine.push_back(p);
        }
        if (i % 5 == 0) {
          void *q = nullptr;
          {
            std::lock_guard<std::mutex> g(m);
            if (!handed.empty()) {
              q = handed.back();
              handed.pop_back();
            }
          }
          free(q);
        }
      }
      for (void *p : mine)
        free(p);
      std::string s(1000, 'a' + t); // and a thread-local CRT state on the way out
      sum += local + s.size();
    });
  for (auto &t : ts)
    t.join();
  for (void *p : handed)
    free(p);
  return sum.load();
}

int main(int argc, char **argv) {
  if (argc < 3) {
    fprintf(stderr, "usage: private_heap_test <mode> <seed>\n");
    return 2;
  }
  const char *mode = argv[1];
  int seed = atoi(argv[2]);
  printf("registry %016llx\n", static_cast<unsigned long long>(registry.digest()));
  registry.change(seed);

  uint64_t h = 0;
  if (!strcmp(mode, "basic")) {
    h = basic(seed);
  } else if (!strcmp(mode, "threads")) {
    h = threads(seed);
  } else if (!strcmp(mode, "foreign")) {
    // After the snapshot: the worker cannot undo this, and retires.
    wchar_t *env = GetEnvironmentStringsW();
    CHECK(HeapSize(GetProcessHeap(), 0, env) != (SIZE_T)-1);
    CHECK(HeapFree(GetProcessHeap(), 0, env));
  } else if (!strcmp(mode, "lookup")) {
    // Looked up by name, HeapAlloc is the same heap as malloc's.
    auto alloc = reinterpret_cast<decltype(&HeapAlloc)>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "HeapAlloc"));
    void *p = alloc(GetProcessHeap(), 0, 100);
    CHECK(p != nullptr);
    CHECK(_msize(p) == 100);
    free(p);
  } else if (!strcmp(mode, "lookup-unknown")) {
    // A heap function the private heap does not answer: the worker retires.
    CHECK(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "HeapCreate") != nullptr);
  } else if (!strcmp(mode, "exit")) {
    for (int i = 0; i < 1000; ++i)
      malloc(100 + i);
    printf("exiting %d\n", failures);
    fflush(stdout);
    exit(failures ? 1 : 7);
  } else if (!strcmp(mode, "exit-thread")) {
    // An exit while a thread the job started still runs: cold, the exit ends it;
    // warm, the worker cannot return from the exit, and retires.
    HANDLE t = CreateThread(
        nullptr, 0, [](void *) -> DWORD { Sleep(INFINITE); return 0; }, nullptr, 0, nullptr);
    CHECK(t != nullptr);
    printf("exiting %d\n", failures);
    fflush(stdout);
    exit(failures ? 1 : 7);
  } else {
    fprintf(stderr, "unknown mode %s\n", mode);
    return 2;
  }
  printf("%s %d %016llx failures %d\n", mode, seed, static_cast<unsigned long long>(h), failures);
  return failures ? 1 : 0;
}
