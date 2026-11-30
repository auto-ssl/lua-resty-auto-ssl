/* LD_PRELOAD shim for running the suite on Apple silicon.
 *
 * Rosetta 2 accepts MAP_32BIT but ignores it: the mapping comes back above
 * 4 GiB. LuaJIT builds without LJ_GC64 (every OpenResty before 1.21, so the
 * openresty1.13 image) keep 32-bit pointers into their heap and refuse those
 * mappings with "not enough memory", which makes nginx fail to start.
 *
 * Requests carrying MAP_32BIT are therefore served from a cursor walking the
 * low address space with MAP_FIXED. User supplied fixed mappings and every
 * other mmap() call pass through untouched. On real x86 hardware the shim is
 * a no-op apart from the bookkeeping, since the kernel honours MAP_32BIT
 * there anyway.
 *
 * Everything goes through the raw syscall instead of dlsym(RTLD_NEXT, ...):
 * resolving the next mmap needs dlsym, and dlsym itself may call mmap, which
 * would re-enter this wrapper while the dynamically linked symbol is still
 * unresolved.
 */
#define _GNU_SOURCE
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <stdint.h>
#include <stddef.h>

static uintptr_t cursor = 0x20000000UL;
#define CEILING 0x100000000UL

static void *real_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
  return (void *)syscall(SYS_mmap, addr, len, prot, flags, fd, off);
}

void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
  if (!(flags & MAP_32BIT) || (flags & MAP_FIXED))
    return real_mmap(addr, len, prot, flags & ~MAP_32BIT, fd, off);

  size_t span = (len + 0xfffff) & ~(size_t)0xfffff;
  int fixed = (flags & ~(MAP_32BIT | MAP_FIXED)) | MAP_FIXED;
  while (cursor + len <= CEILING) {
    void *p = real_mmap((void *)cursor, len, prot, fixed, fd, off);
    if (p != MAP_FAILED) {
      cursor += span;
      return p;
    }
    cursor += span;
  }

  /* Low address space exhausted: fall back to whatever the kernel gives. */
  return real_mmap(addr, len, prot, flags & ~MAP_32BIT, fd, off);
}

/* glibc exports mmap64() separately on 64 bit targets, and this is the
 * spelling LuaJIT calls. */
void *mmap64(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
  return mmap(addr, len, prot, flags, fd, off);
}
