#include "unicorn_test.h"

static void test_map_correct(void)
{
    uc_engine *uc;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, 0x40000, 0x1000 * 16, UC_PROT_ALL)); // [0x40000, 0x50000]
    OK(uc_mem_map(uc, 0x60000, 0x1000 * 16, UC_PROT_ALL)); // [0x60000, 0x70000]
    OK(uc_mem_map(uc, 0x20000, 0x1000 * 16, UC_PROT_ALL)); // [0x20000, 0x30000]
    uc_assert_err(UC_ERR_MAP,
                  uc_mem_map(uc, 0x10000, 0x2000 * 16, UC_PROT_ALL));
    uc_assert_err(UC_ERR_MAP,
                  uc_mem_map(uc, 0x25000, 0x1000 * 16, UC_PROT_ALL));
    uc_assert_err(UC_ERR_MAP,
                  uc_mem_map(uc, 0x35000, 0x1000 * 16, UC_PROT_ALL));
    uc_assert_err(UC_ERR_MAP,
                  uc_mem_map(uc, 0x45000, 0x1000 * 16, UC_PROT_ALL));
    uc_assert_err(UC_ERR_MAP,
                  uc_mem_map(uc, 0x55000, 0x2000 * 16, UC_PROT_ALL));
    OK(uc_mem_map(uc, 0x35000, 0x5000, UC_PROT_ALL));
    OK(uc_mem_map(uc, 0x50000, 0x5000, UC_PROT_ALL));

    OK(uc_close(uc));
}

static void test_map_wrapping(void)
{
    uc_engine *uc;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    uc_assert_err(UC_ERR_ARG, uc_mem_map(uc, (~0ll - 0x4000) & ~0xfff, 0x8000,
                                         UC_PROT_ALL));

    OK(uc_close(uc));
}

static void test_mem_protect(void)
{
    uc_engine *qc;
    int r_eax = 0x2000;
    int r_esi = 0xdeadbeef;
    uint32_t mem;
    // add [eax + 4], esi
    char code[] = {0x01, 0x70, 0x04};

    OK(uc_open(UC_ARCH_X86, UC_MODE_32, &qc));
    OK(uc_reg_write(qc, UC_X86_REG_EAX, &r_eax));
    OK(uc_reg_write(qc, UC_X86_REG_ESI, &r_esi));
    OK(uc_mem_map(qc, 0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC));
    OK(uc_mem_map(qc, 0x2000, 0x1000, UC_PROT_READ));
    OK(uc_mem_protect(qc, 0x2000, 0x1000, UC_PROT_READ | UC_PROT_WRITE));
    OK(uc_mem_write(qc, 0x1000, code, sizeof(code)));

    OK(uc_emu_start(qc, 0x1000, 0x1000 + sizeof(code) - 1, 0, 1));
    OK(uc_mem_read(qc, 0x2000 + 4, &mem, 4));

    TEST_CHECK(LEINT32(mem) == 0xdeadbeef);

    OK(uc_close(qc));
}

static void test_splitting_mem_unmap(void)
{
    uc_engine *uc;

    OK(uc_open(UC_ARCH_X86, UC_MODE_32, &uc));

    OK(uc_mem_map(uc, 0x20000, 0x1000, UC_PROT_NONE));
    OK(uc_mem_map(uc, 0x21000, 0x2000, UC_PROT_NONE));

    OK(uc_mem_unmap(uc, 0x21000, 0x1000));

    OK(uc_close(uc));
}

static uint64_t test_splitting_mmio_unmap_read_callback(uc_engine *uc,
                                                        uint64_t offset,
                                                        unsigned size,
                                                        void *user_data)
{
    TEST_CHECK(offset == 4);
    TEST_CHECK(size == 4);

    return 0x19260817;
}

static void test_splitting_mmio_unmap(void)
{
    uc_engine *uc;
    // mov ecx, [0x3004] <-- normal read
    // mov ebx, [0x4004] <-- mmio read
    char code[] = "\x8b\x0d\x04\x30\x00\x00\x8b\x1d\x04\x40\x00\x00";
    int r_ecx, r_ebx;
    int bytes = LEINT32(0xdeadbeef);

    OK(uc_open(UC_ARCH_X86, UC_MODE_32, &uc));

    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0x1000, code, sizeof(code) - 1));

    OK(uc_mmio_map(uc, 0x3000, 0x2000, test_splitting_mmio_unmap_read_callback,
                   NULL, NULL, NULL));

    // Map a ram area instead
    OK(uc_mem_unmap(uc, 0x3000, 0x1000));
    OK(uc_mem_map(uc, 0x3000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0x3004, &bytes, 4));

    OK(uc_emu_start(uc, 0x1000, 0x1000 + sizeof(code) - 1, 0, 0));

    OK(uc_reg_read(uc, UC_X86_REG_ECX, &r_ecx));
    OK(uc_reg_read(uc, UC_X86_REG_EBX, &r_ebx));

    TEST_CHECK(r_ecx == 0xdeadbeef);
    TEST_CHECK(r_ebx == 0x19260817);

    OK(uc_close(uc));
}

static void test_mem_protect_map_ptr(void)
{
    uc_engine *uc;
    uint64_t val = 0x114514;
    uint8_t *data1 = NULL;
    uint8_t *data2 = NULL;
    uint64_t mem;

    data1 = calloc(sizeof(*data1), 0x4000);
    data2 = calloc(sizeof(*data2), 0x2000);

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));

    OK(uc_mem_map_ptr(uc, 0x4000, 0x4000, UC_PROT_ALL, data1));
    OK(uc_mem_unmap(uc, 0x6000, 0x2000));
    OK(uc_mem_map_ptr(uc, 0x6000, 0x2000, UC_PROT_ALL, data2));

    OK(uc_mem_write(uc, 0x6004, &val, 8));
    OK(uc_mem_protect(uc, 0x6000, 0x1000, UC_PROT_READ));
    OK(uc_mem_read(uc, 0x6004, (void *)&mem, 8));

    TEST_CHECK(val == mem);

    OK(uc_close(uc));

    free(data2);
    free(data1);
}

static void test_map_at_the_end(void)
{
    uc_engine *uc;
    uint8_t mem[0x1000];

    memset(mem, 0xff, 0x100);

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));

    OK(uc_mem_map(uc, 0xfffffffffffff000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0xfffffffffffff000, mem, sizeof(mem)));

    uc_assert_err(UC_ERR_WRITE_UNMAPPED,
                  uc_mem_write(uc, 0xffffffffffffff00, mem, sizeof(mem)));
    uc_assert_err(UC_ERR_WRITE_UNMAPPED, uc_mem_write(uc, 0, mem, sizeof(mem)));

    OK(uc_close(uc));
}

static void test_map_wrap(void)
{
    uc_engine *uc;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));

    uc_assert_err(UC_ERR_ARG,
                  uc_mem_map(uc, 0xfffffffffffff000, 0x2000, UC_PROT_ALL));

    OK(uc_close(uc));
}

static void test_map_big_memory(void)
{
    uc_engine *uc;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));

#if defined(_WIN32) || defined(__WIN32__) || defined(__WINDOWS__)
    uint64_t requested_size = 0xfffffffffffff000; // assume 4K page size
#else
    long ps = sysconf(_SC_PAGESIZE);
    uint64_t requested_size = (uint64_t)(-ps);
#endif

    uc_assert_err(UC_ERR_NOMEM,
                  uc_mem_map(uc, 0x0, requested_size, UC_PROT_ALL));

    OK(uc_close(uc));
}

static void test_mem_protect_remove_exec_callback(uc_engine *uc, uint64_t addr,
                                                  size_t size, void *data)
{
    uint64_t *p = (uint64_t *)data;
    (*p)++;

    OK(uc_mem_protect(uc, 0x2000, 0x1000, UC_PROT_READ));
}

static void test_mem_protect_remove_exec(void)
{
    uc_engine *uc;
    char code[] = "\x90\xeb\x00\x90";
    uc_hook hk;
    uint64_t called_count = 0;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_map(uc, 0x2000, 0x1000, UC_PROT_ALL));

    OK(uc_mem_write(uc, 0x1000, code, sizeof(code) - 1));
    OK(uc_hook_add(uc, &hk, UC_HOOK_BLOCK,
                   test_mem_protect_remove_exec_callback, (void *)&called_count,
                   1, 0));

    OK(uc_emu_start(uc, 0x1000, 0x1000 + sizeof(code) - 1, 0, 0));

    TEST_CHECK(called_count == 2);

    OK(uc_close(uc));
}

static uint64_t test_mem_protect_mmio_read_cb(struct uc_struct *uc,
                                              uint64_t addr, unsigned size,
                                              void *user_data)
{
    TEST_CHECK(addr == 0x20); // note, it's not 0x1020

    *(uint64_t *)user_data += 1;
    return 0x114514;
}

static void test_mem_protect_mmio_write_cb(struct uc_struct *uc, uint64_t addr,
                                           unsigned size, uint64_t data,
                                           void *user_data)
{
    TEST_CHECK(false);
    return;
}

static void test_mem_protect_mmio(void)
{
    uc_engine *uc;
    // mov eax, [0x2020]; mov [0x2020], eax
    char code[] = "\xa1\x20\x20\x00\x00\x00\x00\x00\x00\xa3\x20\x20\x00\x00\x00"
                  "\x00\x00\x00";
    uint64_t called = 0;
    uint64_t r_eax;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, 0x8000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0x8000, code, sizeof(code) - 1));

    OK(uc_mmio_map(uc, 0x1000, 0x3000, test_mem_protect_mmio_read_cb,
                   (void *)&called, test_mem_protect_mmio_write_cb,
                   (void *)&called));
    OK(uc_mem_protect(uc, 0x2000, 0x1000, UC_PROT_READ));

    uc_assert_err(UC_ERR_WRITE_PROT,
                  uc_emu_start(uc, 0x8000, 0x8000 + sizeof(code) - 1, 0, 0));
    OK(uc_reg_read(uc, UC_X86_REG_RAX, &r_eax));

    TEST_CHECK(called == 1);
    TEST_CHECK(r_eax == 0x114514);

    OK(uc_close(uc));
}

static void test_snapshot(void)
{
    uc_engine *uc;
    uc_context *c0, *c1;
    uint32_t mem;
    uint8_t code_data;
    // mov eax, [0x2020]; inc eax; mov [0x2020], eax
    char code[] = "\xa1\x20\x20\x00\x00\x00\x00\x00\x00\xff\xc0\xa3\x20\x20\x00"
                  "\x00\x00\x00\x00\x00";

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_context_alloc(uc, &c0));
    OK(uc_context_alloc(uc, &c1));
    OK(uc_ctl_context_mode(uc, UC_CTL_CONTEXT_MEMORY));
    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0x1000, code, sizeof(code) - 1));

    OK(uc_mem_map(uc, 0x2000, 0x1000, UC_PROT_ALL));
    OK(uc_context_save(uc, c0));

    OK(uc_emu_start(uc, 0x1000, 0x1000 + sizeof(code) - 1, 0, 0));
    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 1);
    OK(uc_context_save(uc, c1));
    OK(uc_emu_start(uc, 0x1000, 0x1000 + sizeof(code) - 1, 0, 0));
    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 2);
    OK(uc_context_restore(uc, c1));

    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 1);
    OK(uc_context_restore(uc, c0));
    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 0);

    OK(uc_mem_read(uc, 0x1000, &code_data, sizeof(code_data)));
    TEST_CHECK(code_data == 0xa1);

    OK(uc_context_free(c0));
    OK(uc_context_free(c1));
    OK(uc_close(uc));
}

static bool test_snapshot_with_vtlb_callback(uc_engine *uc, uint64_t addr,
                                             uc_mem_type type,
                                             uc_tlb_entry *result,
                                             void *user_data)
{
    result->paddr = addr - 0x400000000;
    result->perms = UC_PROT_ALL;
    return true;
}

static void test_snapshot_with_vtlb(void)
{
    uc_engine *uc;
    uc_context *c0, *c1;
    uint32_t mem;
    uc_hook hook;

    // mov eax, [0x2020]; inc eax; mov [0x2020], eax
    char code[] = "\xA1\x20\x20\x00\x00\x04\x00\x00\x00\xFF\xC0\xA3\x20\x20\x00"
                  "\x00\x04\x00\x00\x00";

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));

    // Allocate contexts
    OK(uc_context_alloc(uc, &c0));
    OK(uc_context_alloc(uc, &c1));
    OK(uc_ctl_context_mode(uc, UC_CTL_CONTEXT_MEMORY));

    OK(uc_ctl_tlb_mode(uc, UC_TLB_VIRTUAL));
    OK(uc_hook_add(uc, &hook, UC_HOOK_TLB_FILL,
                   test_snapshot_with_vtlb_callback, NULL, 1, 0));

    // Map physical memory
    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_EXEC | UC_PROT_READ));
    OK(uc_mem_write(uc, 0x1000, code, sizeof(code) - 1));
    OK(uc_mem_map(uc, 0x2000, 0x1000, UC_PROT_ALL));

    // Initial context save
    OK(uc_context_save(uc, c0));

    OK(uc_emu_start(uc, 0x400000000 + 0x1000,
                    0x400000000 + 0x1000 + sizeof(code) - 1, 0, 0));
    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 1);
    OK(uc_context_save(uc, c1));
    OK(uc_emu_start(uc, 0x400000000 + 0x1000,
                    0x400000000 + 0x1000 + sizeof(code) - 1, 0, 0));
    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 2);
    OK(uc_context_restore(uc, c1));
    // TODO check mem
    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 1);
    OK(uc_context_restore(uc, c0));
    OK(uc_mem_read(uc, 0x2020, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 0);
    // TODO check mem

    OK(uc_context_free(c0));
    OK(uc_context_free(c1));
    OK(uc_close(uc));
}

static void test_context_snapshot(void)
{
    uc_engine *uc;
    uc_context *ctx;
    uint64_t baseaddr = 0xfffff1000;
    uint64_t offset = 0x10;
    uint64_t tmp = 1;
    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_ctl_context_mode(uc, UC_CTL_CONTEXT_MEMORY | UC_CTL_CONTEXT_CPU));
    OK(uc_mem_map(uc, baseaddr, 0x1000, UC_PROT_ALL));
    OK(uc_context_alloc(uc, &ctx));
    OK(uc_context_save(uc, ctx));

    OK(uc_mem_write(uc, baseaddr + offset, &tmp, sizeof(tmp)));
    OK(uc_mem_read(uc, baseaddr + offset, &tmp, sizeof(tmp)));
    TEST_CHECK(tmp == 1);
    OK(uc_context_restore(uc, ctx));
    OK(uc_mem_read(uc, baseaddr + offset, &tmp, sizeof(tmp)));
    TEST_CHECK(tmp == 0);

    tmp = 2;
    OK(uc_mem_write(uc, baseaddr + offset, &tmp, sizeof(tmp)));
    OK(uc_mem_read(uc, baseaddr + offset, &tmp, sizeof(tmp)));
    TEST_CHECK(tmp == 2);
    OK(uc_context_restore(uc, ctx));
    OK(uc_mem_read(uc, baseaddr + offset, &tmp, sizeof(tmp)));
    TEST_CHECK(tmp == 0);

    OK(uc_context_free(ctx));
    OK(uc_close(uc));
}

static void test_snapshot_unmap(void)
{
    uc_engine *uc;
    uc_context *ctx;
    uint64_t tmp;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_ctl_context_mode(uc, UC_CTL_CONTEXT_MEMORY | UC_CTL_CONTEXT_CPU));
    OK(uc_mem_map(uc, 0x1000, 0x2000, UC_PROT_ALL));

    tmp = 1;
    OK(uc_mem_write(uc, 0x1000, &tmp, sizeof(tmp)));
    tmp = 2;
    OK(uc_mem_write(uc, 0x2000, &tmp, sizeof(tmp)));

    OK(uc_context_alloc(uc, &ctx));
    OK(uc_context_save(uc, ctx));

    uc_assert_err(UC_ERR_ARG, uc_mem_unmap(uc, 0x1000, 0x1000));
    OK(uc_mem_unmap(uc, 0x1000, 0x2000));
    uc_assert_err(UC_ERR_READ_UNMAPPED,
                  uc_mem_read(uc, 0x1000, &tmp, sizeof(tmp)));
    uc_assert_err(UC_ERR_READ_UNMAPPED,
                  uc_mem_read(uc, 0x2000, &tmp, sizeof(tmp)));

    OK(uc_context_restore(uc, ctx));
    OK(uc_mem_read(uc, 0x1000, &tmp, sizeof(tmp)));
    TEST_CHECK(tmp == 1);
    OK(uc_mem_read(uc, 0x2000, &tmp, sizeof(tmp)));
    TEST_CHECK(tmp == 2);

    OK(uc_context_free(ctx));
    OK(uc_close(uc));
}

static void parts_increment(size_t idx, char parts[3])
{
    if (idx && idx % 3 == 0) {
        if (++parts[2] > '9') {
            parts[2] = '0';
            if (++parts[1] > 'z') {
                parts[1] = 'a';
                if (++parts[0] > 'Z')
                    parts[0] = 'A';
            }
        }
    }
}

// Create a pattern string. It works the same as
// https://github.com/rapid7/metasploit-framework/blob/master/tools/exploit/pattern_create.rb
static void pattern_create(char *buf, size_t len)
{
    char parts[] = {'A', 'a', '0'};
    size_t i;

    for (i = 0; i < len; i++) {
        buf[i] = parts[i % 3];
        parts_increment(i, parts);
    }
}

static bool pattern_verify(const char *buf, size_t len)
{
    char parts[] = {'A', 'a', '0'};
    size_t i;

    for (i = 0; i < len; i++) {
        if (buf[i] != parts[i % 3])
            return false;
        parts_increment(i, parts);
    }

    return true;
}

// Test for reading and writing memory block that are bigger than INT_MAX.
static void test_mem_read_and_write_large_memory_block(void)
{
    uc_engine *uc;
    uint64_t mem_addr = 0x1000000;
    uint64_t mem_size = 0x9f000000;
    char *pmem = NULL;

    if (sizeof(void *) < 8) {
        // Don't perform the test on a 32-bit platforms since we may not have
        // enough memory space.
        return;
    }
    // Android CI/CD services do not have enough memory capacity for this
    // test to work. Executing it will result in a permanent loop with the
    // low memory killer daemon. 
#ifdef __ANDROID__
    return;
#endif 

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map(uc, mem_addr, mem_size, UC_PROT_ALL));

    pmem = malloc(mem_size);
    if (TEST_CHECK(pmem != NULL)) {
        pattern_create(pmem, mem_size);

        OK(uc_mem_write(uc, mem_addr, pmem, mem_size));
        memset(pmem, 'a', mem_size);
        OK(uc_mem_read(uc, mem_addr, pmem, mem_size));
        TEST_CHECK(pattern_verify(pmem, mem_size));
        free(pmem);
    }

    OK(uc_mem_unmap(uc, mem_addr, mem_size));
    OK(uc_close(uc));
}

static bool test_v2p_tlb_fill(uc_engine *uc, uint64_t addr, uc_mem_type type,
                               uc_tlb_entry *result, void *user_data)               
{
    if (type != UC_MEM_READ)
        return false;
    result->paddr = addr;
    result->perms = UC_PROT_READ;
    return true;
}

static void test_virtual_to_physical(void)
{
    uc_engine *uc;
    uc_hook hook;
    uint64_t res;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_ctl_tlb_mode(uc, UC_TLB_VIRTUAL));
    OK(uc_hook_add(uc, &hook, UC_HOOK_TLB_FILL, test_v2p_tlb_fill, NULL, 1, 0));

    OK(uc_vmem_translate(uc, 0x1000, UC_PROT_READ, &res));
    uc_assert_err(UC_ERR_WRITE_PROT,
                  uc_vmem_translate(uc, 0x1000, UC_PROT_WRITE, &res));
    OK(uc_close(uc));
}

static bool test_virtual_write_tlb_fill(uc_engine *uc, uint64_t addr, uc_mem_type type,
                                        uc_tlb_entry *result, void *user_data)
{
    if (addr < 0x1000)
        return false;
    result->paddr = addr - 0x1000;
    result->perms = UC_PROT_ALL;
    return true;
}

static void test_virtual_write(void)
{
    uc_engine *uc;
    uc_hook hook;
    uint64_t rax = 21;
    uint64_t res = 0;
    /*
     * mov rax, [0x2000]
     */
    char code[] = { 0x48, 0x8B, 0x04, 0x25, 0x00, 0x20, 0x00, 0x00 };

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_ctl_tlb_mode(uc, UC_TLB_VIRTUAL));
    OK(uc_hook_add(uc, &hook, UC_HOOK_TLB_FILL, test_virtual_write_tlb_fill, NULL, 1, 0));
    OK(uc_mem_map(uc, 0x0, 0x2000, UC_PROT_ALL));

    OK(uc_vmem_write(uc, 0x1000, UC_PROT_EXEC, code, sizeof(code)));
    OK(uc_vmem_write(uc, 0x2000, UC_PROT_READ, &rax, sizeof(rax)));

    OK(uc_emu_start(uc, 0x1000, 0x1000 + sizeof(code) - 1, 0, 1));
    OK(uc_reg_read(uc, UC_X86_REG_RAX, &res));
    TEST_CHECK(rax == res);

    OK(uc_close(uc));
}

static void test_mem_protect_remove_read(void)
{
    const char code[] = "\x48\x8b\x03"; // mov rax, [rbx]
    uint64_t address = 0x5000;
    uc_engine *uc;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC));
    OK(uc_mem_write(uc, 0x1000, code, sizeof(code) - 1));
    OK(uc_mem_map(uc, address, 0x1000, UC_PROT_READ));
    OK(uc_reg_write(uc, UC_X86_REG_RBX, &address));

    OK(uc_emu_start(uc, 0x1000, 0x1003, 0, 0));
    OK(uc_mem_protect(uc, address, 0x1000, UC_PROT_NONE));
    uc_assert_err(UC_ERR_READ_PROT, uc_emu_start(uc, 0x1000, 0x1003, 0, 0));

    OK(uc_close(uc));
}

#define LAYOUT_PAGES 1536
#define LAYOUT_CODE 0x1000

static uint32_t layout_random(uint32_t *state)
{
    *state = *state * 1664525 + 1013904223;
    return *state >> 8;
}

static uc_err layout_expect(int perms, int needed, uc_err unmapped, uc_err prot)
{
    if (perms < 0) {
        return unmapped;
    }
    return (perms & needed) ? UC_ERR_OK : prot;
}

// Change the layout at random and check that the guest sees each change
static void test_mem_layout_changes(void)
{
    // Covers whole 2 MB blocks, so that regions of all sizes occur
    const uint64_t base = 0x7ff000200000;
    // mov rax, [rbx]; mov [rbx], rax
    const char code[] = "\x48\x8b\x03\x48\x89\x03";
    int *perms = malloc(LAYOUT_PAGES * sizeof(*perms));
    uint64_t *tags = calloc(LAYOUT_PAGES, sizeof(*tags));
    uint32_t state = 1;
    uc_engine *uc;
    int i, step;

    for (i = 0; i < LAYOUT_PAGES; i++) {
        perms[i] = -1;
    }

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, LAYOUT_CODE, 0x1000, UC_PROT_READ | UC_PROT_EXEC));
    OK(uc_mem_write(uc, LAYOUT_CODE, code, sizeof(code) - 1));

    for (step = 0; step < 4000; step++) {
        bool big = layout_random(&state) % 64 == 0;
        int count = big ? 512 : 1 + layout_random(&state) % 12;
        int first = big ? 512 * (layout_random(&state) % 3)
                        : layout_random(&state) % (LAYOUT_PAGES - count);
        uint64_t address = base + first * 0x1000ull;
        // No access, or at least readable
        int new_perms = layout_random(&state) % 4
                            ? (int)(layout_random(&state) % (UC_PROT_ALL + 1)) |
                                  UC_PROT_READ
                            : UC_PROT_NONE;
        int op = layout_random(&state) % 4;
        int mapped = 0;

        for (i = first; i < first + count; i++) {
            mapped += perms[i] >= 0;
        }

        if (op < 2) {
            uc_assert_err((mapped ? UC_ERR_MAP : UC_ERR_OK),
                          uc_mem_map(uc, address, count * 0x1000ull, new_perms));
        } else if (op == 2) {
            uc_assert_err((mapped == count ? UC_ERR_OK : UC_ERR_NOMEM),
                          uc_mem_unmap(uc, address, count * 0x1000ull));
            new_perms = -1;
        } else {
            uc_assert_err(
                (mapped == count ? UC_ERR_OK : UC_ERR_NOMEM),
                uc_mem_protect(uc, address, count * 0x1000ull, new_perms));
        }

        if (op < 2 ? mapped == 0 : mapped == count) {
            for (i = first; i < first + count; i++) {
                perms[i] = new_perms;
                if (op < 2) {
                    // Starts with a nop for the fetch below
                    tags[i] = (((uint64_t)step << 32 | i) << 8) | 0x90;
                    OK(uc_mem_write(uc, base + i * 0x1000ull, &tags[i],
                                    sizeof(tags[i])));
                }
            }
        }

        for (i = 0; i < 6; i++) {
            int page = i < 3 ? first + layout_random(&state) % count
                             : layout_random(&state) % LAYOUT_PAGES;
            uint64_t target = base + page * 0x1000ull, value = 0;

            uc_assert_err((perms[page] < 0 ? UC_ERR_READ_UNMAPPED : UC_ERR_OK),
                          uc_mem_read(uc, target, &value, sizeof(value)));
            TEST_CHECK(perms[page] < 0 || value == tags[page]);

            OK(uc_reg_write(uc, UC_X86_REG_RBX, &target));
            uc_assert_err(layout_expect(perms[page], UC_PROT_READ,
                                        UC_ERR_READ_UNMAPPED, UC_ERR_READ_PROT),
                          uc_emu_start(uc, LAYOUT_CODE, LAYOUT_CODE + 3, 0, 0));
            if (perms[page] >= 0 && (perms[page] & UC_PROT_READ)) {
                OK(uc_reg_read(uc, UC_X86_REG_RAX, &value));
                TEST_CHECK(value == tags[page]);
            }
            OK(uc_reg_write(uc, UC_X86_REG_RAX, &tags[page]));
            uc_assert_err(
                layout_expect(perms[page], UC_PROT_WRITE, UC_ERR_WRITE_UNMAPPED,
                              UC_ERR_WRITE_PROT),
                uc_emu_start(uc, LAYOUT_CODE + 3, LAYOUT_CODE + 6, 0, 0));
            uc_assert_err(layout_expect(perms[page], UC_PROT_EXEC,
                                        UC_ERR_FETCH_UNMAPPED,
                                        UC_ERR_FETCH_PROT),
                          uc_emu_start(uc, target, target + 1, 0, 0));

            // A denied access leaves a TLB entry that lets the next one pass,
            // which is not what this test is about
            if (perms[page] != UC_PROT_ALL) {
                OK(uc_ctl_flush_tlb(uc));
            }
        }
    }

    OK(uc_close(uc));
    free(tags);
    free(perms);
}

enum hook_map_change {
    HOOK_FLUSH_TLB,
    HOOK_PROTECT,
    HOOK_MAP_OTHER,
    HOOK_REMAP,
    HOOK_UNMAP,
};

static void test_mem_hook_change_callback(uc_engine *uc, uc_mem_type type,
                                          uint64_t address, int size,
                                          int64_t value, void *user_data)
{
    switch (*(enum hook_map_change *)user_data) {
    case HOOK_FLUSH_TLB:
        OK(uc_ctl_flush_tlb(uc));
        break;
    case HOOK_PROTECT:
        OK(uc_mem_protect(uc, 0x5000, 0x1000, UC_PROT_READ | UC_PROT_WRITE));
        break;
    case HOOK_MAP_OTHER:
        OK(uc_mem_map(uc, 0x9000, 0x1000, UC_PROT_ALL));
        OK(uc_mem_unmap(uc, 0x9000, 0x1000));
        break;
    case HOOK_REMAP:
        OK(uc_mem_unmap(uc, 0x5000, 0x1000));
        OK(uc_mem_map(uc, 0x5000, 0x1000, UC_PROT_ALL));
        break;
    case HOOK_UNMAP:
        OK(uc_mem_unmap(uc, 0x5000, 0x1000));
        break;
    }
}

// A memory hook may change the memory map or flush the TLB under its access.
static void test_mem_hook_change_map(void)
{
    // mov qword ptr [rbx], rax; mov rcx, qword ptr [rbx]
    const char code[] = "\x48\x89\x03\x48\x8b\x0b";
    const uint64_t value = 0x1122334455667788;
    enum hook_map_change change;

    for (change = HOOK_FLUSH_TLB; change <= HOOK_UNMAP; change++) {
        uc_engine *uc;
        uc_hook hook;
        uint64_t rbx = 0x5000, rax = value, rcx = 0, stored = 0;

        OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
        OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC));
        OK(uc_mem_write(uc, 0x1000, code, sizeof(code) - 1));
        OK(uc_mem_map(uc, 0x5000, 0x1000, UC_PROT_ALL));
        OK(uc_reg_write(uc, UC_X86_REG_RBX, &rbx));
        OK(uc_reg_write(uc, UC_X86_REG_RAX, &rax));

        OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_WRITE,
                       test_mem_hook_change_callback, &change, 1, 0));
        uc_assert_err((change == HOOK_UNMAP ? UC_ERR_WRITE_UNMAPPED : UC_ERR_OK),
                      uc_emu_start(uc, 0x1000, 0x1003, 0, 0));
        OK(uc_hook_del(uc, hook));
        if (change == HOOK_UNMAP) {
            OK(uc_mem_map(uc, 0x5000, 0x1000, UC_PROT_ALL));
        } else {
            OK(uc_mem_read(uc, 0x5000, &stored, sizeof(stored)));
            TEST_CHECK(stored == value);
        }

        OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_READ,
                       test_mem_hook_change_callback, &change, 1, 0));
        uc_assert_err((change == HOOK_UNMAP ? UC_ERR_READ_UNMAPPED : UC_ERR_OK),
                      uc_emu_start(uc, 0x1003, 0x1006, 0, 0));
        if (change != HOOK_UNMAP) {
            OK(uc_reg_read(uc, UC_X86_REG_RCX, &rcx));
            TEST_CHECK(rcx == (change == HOOK_REMAP ? 0 : value));
        }
        OK(uc_close(uc));
    }
}

static void test_written_pages_callback(uint64_t address, void *user_data)
{
    uint64_t *pages = user_data;

    TEST_CHECK(address >= 0x10000 && address < 0x20000);
    TEST_CHECK(!(*pages & (1ull << ((address - 0x10000) >> 12))));
    *pages |= 1ull << ((address - 0x10000) >> 12);
}

static uint64_t test_written_pages_take(uc_engine *uc)
{
    uint64_t pages = 0;

    OK(uc_take_written_pages(uc, test_written_pages_callback, &pages));
    return pages;
}

static void test_written_pages_run(uc_engine *uc, uint64_t size)
{
    uint64_t data = 0x10000, string = 0x15800, count = 0x2000;

    OK(uc_reg_write(uc, UC_X86_REG_RBX, &data));
    OK(uc_reg_write(uc, UC_X86_REG_RDI, &string));
    OK(uc_reg_write(uc, UC_X86_REG_RCX, &count));
    OK(uc_emu_start(uc, 0x1f000, 0x1f000 + size, 0, 0));
}

static void test_written_pages(void)
{
    uc_engine *uc;
    const char code[] = "\x48\x89\x03"                 // mov [rbx], rax
                        "\x48\x89\x83\xfc\x1f\x00\x00" // mov [rbx+0x1ffc], rax
                        "\xf0\x48\x0f\xc1\x83\x00\x40\x00"
                        "\x00"     // lock xadd [rbx+0x4000], rax
                        "\xf3\xaa" // rep stosb
                        "\x66\x0f\x7f\x83\x00\xa0\x00"
                        "\x00"                         // movdqa [rbx+0xa000], xmm0
                        "\x48\x8b\x8b\x00\xb0\x00\x00" // mov rcx, [rbx+0xb000]
                        "\x88\x83\x00\xf8\x00\x00"     // mov [rbx+0xf800], al
                        "\x48\x89\x03";                // mov [rbx], rax
    const uint64_t size = sizeof(code) - 1;
    const uint64_t written = 0x84f7;
    const uint64_t value = 1;

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, 0x10000, 0xf000, UC_PROT_READ | UC_PROT_WRITE));
    OK(uc_mem_map(uc, 0x1f000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0x1f000, code, size));
    OK(uc_mem_write(uc, 0x1f100, code, 3));
    uc_assert_err(UC_ERR_ARG,
                  uc_take_written_pages(uc, test_written_pages_callback, NULL));

    test_written_pages_run(uc, size);
    OK(uc_track_written_pages(uc, true));
    TEST_CHECK(test_written_pages_take(uc) == 0);

    test_written_pages_run(uc, size);
    test_written_pages_run(uc, size);
    TEST_CHECK(test_written_pages_take(uc) == written);
    TEST_CHECK(test_written_pages_take(uc) == 0);
    test_written_pages_run(uc, size);
    TEST_CHECK(test_written_pages_take(uc) == written);

    OK(uc_mem_write(uc, 0x13000, &value, sizeof(value)));
    TEST_CHECK(test_written_pages_take(uc) == 0);

    // The same address again in new memory.
    OK(uc_emu_start(uc, 0x1f100, 0x1f103, 0, 0));
    TEST_CHECK(test_written_pages_take(uc) == 1);
    OK(uc_mem_unmap(uc, 0x10000, 0x1000));
    OK(uc_mem_map(uc, 0x10000, 0x1000, UC_PROT_ALL));
    OK(uc_emu_start(uc, 0x1f100, 0x1f103, 0, 0));
    TEST_CHECK(test_written_pages_take(uc) == 1);

    OK(uc_track_written_pages(uc, false));
    test_written_pages_run(uc, size);
    uc_assert_err(UC_ERR_ARG,
                  uc_take_written_pages(uc, test_written_pages_callback, NULL));
    OK(uc_close(uc));
}

TEST_LIST = {{"test_map_correct", test_map_correct},
             {"test_map_wrapping", test_map_wrapping},
             {"test_mem_protect", test_mem_protect},
             {"test_splitting_mem_unmap", test_splitting_mem_unmap},
             {"test_splitting_mmio_unmap", test_splitting_mmio_unmap},
             {"test_mem_protect_map_ptr", test_mem_protect_map_ptr},
             {"test_map_at_the_end", test_map_at_the_end},
             {"test_map_wrap", test_map_wrap},
             {"test_map_big_memory", test_map_big_memory},
             {"test_mem_protect_remove_exec", test_mem_protect_remove_exec},
             {"test_mem_protect_mmio", test_mem_protect_mmio},
             {"test_snapshot", test_snapshot},
             {"test_snapshot_with_vtlb", test_snapshot_with_vtlb},
             {"test_context_snapshot", test_context_snapshot},
             {"test_snapshot_unmap", test_snapshot_unmap},
             {"test_mem_read_and_write_large_memory_block",
              test_mem_read_and_write_large_memory_block},
             {"test_virtual_to_physical", test_virtual_to_physical},
             {"test_virtual_write", test_virtual_write},
             {"test_mem_protect_remove_read", test_mem_protect_remove_read},
             {"test_mem_layout_changes", test_mem_layout_changes},
             {"test_mem_hook_change_map", test_mem_hook_change_map},
             {"test_written_pages", test_written_pages},
             {NULL, NULL}};
