/*
 * Generic Hikvision-style TFTP rescue for Reolink cameras with a Novatek U-Boot
 * (ARM32 U-Boot 2019.04 and AArch64 U-Boot 2021.10). One binary per architecture; everything
 * board specific is in struct rcfg, filled in by reolink_rescue_inject.py (which also relocates
 * this blob to its load address, see build_generic.sh).
 *
 * Hooked in front of the boot command (bootcmd, "nvt_boot"). Every boot:
 *   camera asks the TFTP server for cfg.file ("firmware.pak", an unmodified Reolink .pak / .paks of
 *   any of the four container formats) using U-Boot's own network env (192.168.1.99 -> 192.168.1.11
 *   on all Novatek Reolink U-Boots seen so far). No server -> about 3 s lost, normal boot.
 *   File received -> CRC, layout, board checks -> each allowed section is written to its partition
 *   (NOR: sf update, NAND: nand erase + write, eMMC: mmc write), read back and compared -> normal
 *   boot into the new firmware.
 * loader / fdt.restore / atf / uboot / para / anything not listed in cfg.parts is never written.
 *
 * Only run_command, printf and env_get of U-Boot are called (link addresses in cfg, relocation
 * offset taken from the cmd_tbl pointer the hook is called with). The code runs from the original
 * U-Boot load area, which U-Boot no longer uses after relocating itself.
 *
 * Status reports for the TFTP server (no UART needed): read requests for
 * "rescue-<tag>[-<name>][-<a>[-<b>]]", only sent once the server is known to be there.
 */
typedef unsigned int u32;
typedef unsigned char u8;
typedef unsigned long ulong;          /* pointer sized: 4 bytes on ARM32, 8 on AArch64 */

#define BLOB_VERSION 6                /* reported as "rescue-got-v6-..." */
#define CFG_VERSION  1

#define FLASH_NOR  1
#define FLASH_NAND 2
#define FLASH_EMMC 3

#define MAX_PARTS 16
#define MAX_SECS  32

struct cpart { char name[16]; u32 off, size; };

struct rcfg {
	char magic[8] __attribute__((nonstring));   /* "RSCUECFG" */
	u32 cfg_version, blob_version;
	ulong cmd_entry;              /* link address of the hooked cmd_tbl entry */
	ulong orig_fn;                /* its original command function */
	ulong run_command, printf, env_get;
	ulong pak_addr, pak_max;      /* TFTP buffer */
	ulong verify_addr, verify_max;  /* read-back buffer */
	ulong dram_start, dram_size;  /* expected bd->bi_dram[0] (lmb), 0/0: search loosely */
	u32 flash, page, mmc_dev, nparts;
	u32 pak_type;                 /* classic PAK header type (board family), 0: any */
	u32 kernel_magic;             /* first word of the kernel image, 0: no check */
	u32 flags, reserved;
	struct cpart parts[MAX_PARTS];   /* write order */
	char board[32];               /* PAKS board name, "" = no check */
	char fdt_match[48];           /* string the package fdt must contain, "" = no check */
	char file[32];
	char cam_ip[16], server_ip[16];  /* "" = keep U-Boot's env */
	char name[32];                /* shown in messages */
	u32 end_magic;
};

#define CFG_FLAG_NO_ETHADDR_FIX 1

__attribute__((used, section(".data.cfg")))
struct rcfg cfg = {
	.magic = "RSCUECFG",
	.cfg_version = CFG_VERSION,
	.blob_version = BLOB_VERSION,
	.file = "firmware.pak",
	.name = "?",
	.end_magic = 0x4746434eu,     /* "NCFG" */
};

#define PAK_MAGIC   0x32725913u
#define PAK_MAGIC2  0x32725923u
#define PAKS_MAGIC  0x50414b53u   /* "SKAP" */
#define LOER_MAGIC  0x52454f4cu   /* "LOER" */
#define PAKS_BOARD  0x42444944u   /* "DIDB" */
#define PAKS_IMAGE  0x494d4753u   /* "SGMI" */

#ifdef HOST_TEST
extern u8 *host_mem(ulong addr, ulong len);
#define MEM(a, n) host_mem((a), (n))
#else
#define MEM(a, n) ((u8 *)(ulong)(a))
#endif

struct ub {
	int (*run)(const char *cmd, int flag);
	int (*printf)(const char *fmt, ...);
	char *(*env_get)(const char *name);
};

/* ---------- small libc ---------- */
static int str_eq(const char *a, const char *b, int max)
{
	int i;
	for (i = 0; i < max; i++) {
		if (a[i] != b[i])
			return 0;
		if (!a[i])
			return 1;
	}
	return 1;
}

static int mem_eq(const u8 *a, const u8 *b, ulong n)
{
	while (n--)
		if (*a++ != *b++)
			return 0;
	return 1;
}

static u32 rd32(const u8 *p)
{
	return p[0] | p[1] << 8 | p[2] << 16 | (u32)p[3] << 24;
}

/* 64-bit field: the high half must be 0 (everything here is below 4 GiB) */
static int rd64(const u8 *p, u32 *v)
{
	*v = rd32(p);
	return rd32(p + 4) == 0;
}

static int find_bytes(const u8 *h, ulong hn, const char *s)
{
	ulong n = 0, i;
	while (s[n])
		n++;
	if (!n)
		return 1;
	for (i = 0; i + n <= hn; i++)
		if (mem_eq(h + i, (const u8 *)s, n))
			return 1;
	return 0;
}

static u32 parse_hex(const char *s)
{
	u32 v = 0;
	if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
		s += 2;
	for (; *s; s++) {
		char c = *s;
		if (c >= '0' && c <= '9') v = v * 16 + (c - '0');
		else if (c >= 'a' && c <= 'f') v = v * 16 + (c - 'a' + 10);
		else if (c >= 'A' && c <= 'F') v = v * 16 + (c - 'A' + 10);
		else break;
	}
	return v;
}

/* command line builder */
struct sb { char b[200]; int n; };

static void sb_init(struct sb *s)
{
	s->n = 0;
	s->b[0] = 0;
}

static void sb_s(struct sb *s, const char *t)
{
	while (*t && s->n < (int)sizeof(s->b) - 1)
		s->b[s->n++] = *t++;
	s->b[s->n] = 0;
}

static void sb_hex(struct sb *s, const char *pre, u32 v)
{
	static const char hx[] = "0123456789abcdef";
	char t[12];
	int i;
	sb_s(s, pre);
	for (i = 0; i < 8; i++)
		t[i] = hx[(v >> (28 - 4 * i)) & 15];
	t[8] = 0;
	sb_s(s, t);
}

/* small decimal numbers (versions, device indexes); no division: ARM32 has no divide helper here */
static void sb_dec(struct sb *s, u32 v)
{
	static const u32 p10[] = { 1000000000u, 100000000u, 10000000u, 1000000u, 100000u, 10000u, 1000u, 100u, 10u, 1u };
	char t[12];
	int i, n = 0;
	for (i = 0; i < 10; i++) {
		char d = '0';
		while (v >= p10[i]) {
			v -= p10[i];
			d++;
		}
		if (d != '0' || n || i == 9)
			t[n++] = d;
	}
	t[n] = 0;
	sb_s(s, t);
}

static int run_s(struct ub *u, struct sb *s)
{
	return u->run(s->b, 0);
}

static void report(struct ub *u, const char *tag, const char *name, u32 a, u32 b, int nargs)
{
	struct sb s;
	int i;
	sb_init(&s);
	sb_hex(&s, "tftpboot 0x", (u32)cfg.verify_addr);
	sb_s(&s, " rescue-");
	sb_s(&s, tag);
	if (name) {
		sb_s(&s, "-");
		for (i = 0; i < 16 && name[i]; i++) {
			char c = name[i];
			char t[2];
			t[0] = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			       c == '.' || c == '_' ? c : '_';
			t[1] = 0;
			sb_s(&s, t);
		}
	}
	if (nargs > 0) sb_hex(&s, "-", a);
	if (nargs > 1) sb_hex(&s, "-", b);
	run_s(u, &s);
}

/* CRC used by PAK and PAKS: reflected CRC-32 (0xedb88320), register starts at 0, no final xor.
 * The table lives at the start of the read-back buffer (unused until the first read-back, which comes
 * after all CRC checks): keeps the rescue code small enough for 384 KiB U-Boot partitions. */
#define crc_tab ((u32 *)MEM(cfg.verify_addr, 1024))

static u32 crc_update(u32 crc, const u8 *p, ulong n)
{
	while (n--)
		crc = crc_tab[(crc ^ *p++) & 0xff] ^ (crc >> 8);
	return crc;
}

static void crc_init(void)
{
	u32 i, j, c;
	for (i = 0; i < 256; i++) {
		c = i;
		for (j = 0; j < 8; j++)
			c = c & 1 ? 0xedb88320u ^ (c >> 1) : c >> 1;
		crc_tab[i] = c;
	}
}

/* ---------- flash back ends ----------
 * Sources are page aligned and padded with 0xff (align_sections): NAND/eMMC drivers DMA from the
 * buffer and U-Boot skips the cache flush for ranges that do not start on a cache line. */
#define ALIGN_SEC 0x1000u

static u32 round_up(u32 v, u32 a)
{
	return (v + a - 1) & ~(a - 1);
}

static int flash_prepare(struct ub *u)
{
	struct sb s;
	if (cfg.flash == FLASH_NOR)
		return u->run("sf probe 0", 0);
	if (cfg.flash == FLASH_EMMC) {
		sb_init(&s);
		sb_s(&s, "mmc dev ");
		sb_dec(&s, cfg.mmc_dev);
		return run_s(u, &s);
	}
	return 0;
}

static int flash_cmd(struct ub *u, const char *cmd, u32 addr, u32 off, u32 len)
{
	struct sb s;
	sb_init(&s);
	sb_s(&s, cmd);
	sb_hex(&s, " 0x", addr);
	if (cfg.flash == FLASH_EMMC) {
		sb_hex(&s, " 0x", off / 512);
		sb_hex(&s, " 0x", round_up(len, 512) / 512);
	} else {
		sb_hex(&s, " 0x", off);
		sb_hex(&s, " 0x", len);
	}
	return run_s(u, &s);
}

static int flash_write(struct ub *u, const struct cpart *p, u32 src, u32 len)
{
	u32 wlen = round_up(len, cfg.page);
	if (cfg.flash == FLASH_NOR)       /* sf update rewrites only the sectors that differ */
		return flash_cmd(u, "sf update", src, p->off, len);
	if (cfg.flash == FLASH_NAND) {
		struct sb s;
		sb_init(&s);
		sb_hex(&s, "nand erase 0x", p->off);   /* whole partition, bad blocks skipped */
		sb_hex(&s, " 0x", p->size);
		if (run_s(u, &s))
			return 1;
		return flash_cmd(u, "nand write", src, p->off, wlen);
	}
	return flash_cmd(u, "mmc write", src, p->off, wlen);
}

static int flash_read(struct ub *u, const struct cpart *p, u32 len)
{
	u32 rlen = round_up(len, cfg.page);
	if (cfg.flash == FLASH_NOR)
		return flash_cmd(u, "sf read", (u32)cfg.verify_addr, p->off, len);
	if (cfg.flash == FLASH_NAND)
		return flash_cmd(u, "nand read", (u32)cfg.verify_addr, p->off, rlen);
	return flash_cmd(u, "mmc read", (u32)cfg.verify_addr, p->off, rlen);
}

/* ---------- PAK / PAKS checks ---------- */
struct sec { u32 addr, len; const struct cpart *p; };   /* addr: RAM address of the image */

struct pick { struct sec *out; int n, have_kernel, have_rootfs, need_kernel, need_rootfs; const u8 *fdt; u32 fdt_len; };

/* one section of the package: keep it if this board writes it, refuse the whole package if
 * its flash offset / partition size differ from this board's layout */
static int take(struct ub *u, struct pick *pk, const char *name, const u8 *data, u32 len,
		u32 flash_off, u32 part_size)
{
	const u8 *base = MEM(cfg.pak_addr, 0);
	u32 k;
	if (str_eq(name, "fdt", 32)) {
		pk->fdt = data;
		pk->fdt_len = len;
	}
	for (k = 0; k < cfg.nparts; k++)
		if (str_eq(name, cfg.parts[k].name, 16))
			break;
	if (k == cfg.nparts) {
		u->printf("rescue: section %s skipped\n", name);
		return 0;
	}
	if (flash_off != cfg.parts[k].off || part_size != cfg.parts[k].size || len > cfg.parts[k].size) {
		u->printf("rescue: section %s does not fit this board (%x+%x, %x bytes)\n",
			  name, flash_off, part_size, len);
		report(u, "err-layout", name, flash_off, part_size, 2);
		return 1;
	}
	if (str_eq(name, "fdt", 32) && (len < 0x40 || rd32(data) != 0xedfe0dd0u)) {
		u->printf("rescue: fdt section is not a device tree\n");
		report(u, "err-fdt-magic", 0, len >= 4 ? rd32(data) : 0, 0, 1);
		return 1;
	}
	if (str_eq(name, "kernel", 32)) {
		if (cfg.kernel_magic && (len < 4 || rd32(data) != cfg.kernel_magic)) {
			u->printf("rescue: kernel section has an unexpected format\n");
			report(u, "err-kernel-magic", 0, len >= 4 ? rd32(data) : 0, cfg.kernel_magic, 2);
			return 1;
		}
		pk->have_kernel = 1;
	}
	if (str_eq(name, "rootfs", 32))
		pk->have_rootfs = 1;
	if (pk->n >= MAX_SECS) {
		report(u, "err-too-many-sections", 0, 0, 0, 0);
		return 1;
	}
	pk->out[pk->n].addr = (u32)cfg.pak_addr + (u32)(data - base);
	pk->out[pk->n].len = len;
	pk->out[pk->n].p = &cfg.parts[k];
	pk->n++;
	return 0;
}

/* classic PAK: header magic crc type (4 or 8 bytes each), section table {name[32] ver[24] start len},
 * partition table {name[32] a mtd[32] start len}; CRC over data, type byte (field wide), section table */
static int parse_pak(struct ub *u, const u8 *h, u32 fsize, struct pick *pk)
{
	u32 w, ssz, nsec, i, hdr, s0, crc, type;
	static const u8 type_le[8] = { 2, 0, 0, 0, 0, 0, 0, 0 };

	if (fsize < 0x100) {
		report(u, "err-pak-short", 0, fsize, 0, 1);
		return 1;
	}
	/* 64-bit variant: zero high halves of magic / crc / type */
	w = (rd32(h + 4) == 0 && rd32(h + 12) == 0 && rd32(h + 20) == 0) ? 8 : 4;
	ssz = 56 + 2 * w;
	type = rd32(h + 2 * w);
	if (cfg.pak_type && type != cfg.pak_type) {
		u->printf("rescue: PAK type %x, this board uses %x\n", type, cfg.pak_type);
		report(u, "err-board", "type", type, cfg.pak_type, 2);
		return 1;
	}
	for (nsec = 1; nsec < MAX_SECS; nsec++) {
		if (3 * w + (nsec + 1) * ssz > fsize)
			break;
		if (str_eq((const char *)h + 3 * w + nsec * ssz, (const char *)h + 3 * w, 32))
			break;       /* partition table starts (its first name == first section name) */
	}
	hdr = 3 * w + nsec * ssz + nsec * 0x4c;
	s0 = 0xffffffffu;
	for (i = 0; i < nsec && i < MAX_SECS; i++) {
		const u8 *s = h + 3 * w + i * ssz;
		u32 st = rd32(s + 56), ln = rd32(s + 56 + w);
		if (ln && st < s0)
			s0 = st;
	}
	if (nsec >= MAX_SECS || hdr > fsize || s0 < hdr || s0 > fsize) {
		u->printf("rescue: bad PAK header (%d sections)\n", nsec);
		report(u, "err-pak-header", 0, nsec, s0, 2);
		return 1;
	}
	crc = crc_update(0, h + s0, fsize - s0);
	crc = crc_update(crc, type_le, w);
	crc = crc_update(crc, h + 3 * w, nsec * ssz);
	if (crc != rd32(h + w)) {
		u->printf("rescue: PAK CRC %x != %x, damaged file\n", crc, rd32(h + w));
		report(u, "err-crc", 0, crc, rd32(h + w), 2);
		return 1;
	}
	for (i = 0; i < nsec; i++) {
		const u8 *s = h + 3 * w + i * ssz;
		const u8 *pt = h + 3 * w + nsec * ssz + i * 0x4c;
		const char *name = (const char *)s;
		u32 start, len, off = rd32(pt + 68);
		if (w == 8) {
			if (!rd64(s + 56, &start) || !rd64(s + 64, &len)) {
				report(u, "err-outside", name, 0, 0, 0);
				return 1;
			}
		} else {
			start = rd32(s + 56);
			len = rd32(s + 60);
		}
		if (!len || !name[0])
			continue;
		if (start < hdr || start > fsize || len > fsize - start) {
			u->printf("rescue: section %s outside the file\n", name);
			report(u, "err-outside", name, start, len, 2);
			return 1;
		}
		/* partition entry must name the same partition, both offsets must agree */
		if (!str_eq((const char *)pt, name, 32) || rd32(pt + 32) != off)
			off = 0xffffffffu;
		if (take(u, pk, name, h + start, len, off, rd32(pt + 72)))
			return 1;
	}
	return 0;
}

/* PAKS ("SKAP"/"LOER"): file header, board header "DIDB", per image "SGMI" header + data.
 * 32-bit fields: 20 / 84 / 88 bytes; 64-bit fields: 24 / 88 / 104 bytes. One CRC over bytes 8..end. */
static int parse_paks(struct ub *u, const u8 *h, u32 fsize, struct pick *pk)
{
	u32 ns, i, o, w, fh, bh, ih, v, crc;
	const u8 *b;

	if (fsize < 0x80) {
		report(u, "err-pak-short", 0, fsize, 0, 1);
		return 1;
	}
	if (rd32(h + 8) == fsize && rd32(h + 12) == 1 && rd32(h + 16) == 0 && rd32(h + 20) == PAKS_BOARD) {
		w = 4; fh = 20; bh = 84; ih = 88;
	} else if (rd32(h + 8) == fsize && rd32(h + 12) == 0 && rd32(h + 16) == 1 && rd32(h + 20) == 0 &&
		   rd32(h + 24) == PAKS_BOARD) {
		w = 8; fh = 24; bh = 88; ih = 104;
	} else {
		u->printf("rescue: unsupported PAKS header (size/boards/ext)\n");
		report(u, "err-paks-header", 0, rd32(h + 8), fsize, 2);
		return 1;
	}
	b = h + fh;
	if (rd32(b + 72 + w + 4) != 0) {           /* board ext_len */
		report(u, "err-paks-header", 0, 1, 0, 1);
		return 1;
	}
	ns = rd32(b + 72 + w);
	crc = crc_update(0, h + 8, fsize - 8);
	if (crc != rd32(h + 4)) {
		u->printf("rescue: PAKS CRC %x != %x, damaged file\n", crc, rd32(h + 4));
		report(u, "err-crc", 0, crc, rd32(h + 4), 2);
		/* which image is damaged, and where it lies in RAM (each SGMI header has its own CRC) */
		for (i = 0, o = fh + bh; i < ns && i < MAX_SECS && o + ih <= fsize; i++) {
			const u8 *s = h + o;
			u32 len = rd32(s + 72);
			if (rd32(s) != PAKS_IMAGE || len > fsize - o - ih) {
				report(u, "err-crc-hdr", 0, i, (u32)cfg.pak_addr + o, 2);
				break;
			}
			if (crc_update(0, s + ih, len) != rd32(s + 4))
				report(u, "err-crc-img", (const char *)s + 8, (u32)cfg.pak_addr + o + ih, len, 2);
			o += ih + len;
		}
		return 1;
	}
	if (cfg.board[0] && !str_eq((const char *)b + 8, cfg.board, 32)) {
		u->printf("rescue: PAKS is for board %s, this is %s\n", (const char *)b + 8, cfg.board);
		report(u, "err-board", (const char *)b + 8, 0, 0, 0);
		return 1;
	}
	u->printf("rescue: PAKS %s %s\n", (const char *)b + 8, (const char *)b + 40);
	o = fh + bh;
	for (i = 0; i < ns && i < MAX_SECS; i++) {
		const u8 *s = h + o;
		u32 len, fo, ps;
		int ok;
		if (o + ih > fsize || rd32(s) != PAKS_IMAGE) {
			u->printf("rescue: bad PAKS image header %d\n", i);
			report(u, "err-paks-image", 0, i, o, 2);
			return 1;
		}
		if (w == 4) {
			len = rd32(s + 72); fo = rd32(s + 76); ps = rd32(s + 80); v = rd32(s + 84);
			ok = 1;
		} else {
			ok = rd64(s + 72, &len) && rd64(s + 80, &fo) && rd64(s + 88, &ps) && rd64(s + 96, &v);
		}
		if (!ok || v != 0) {
			report(u, "err-paks-image", 0, i, o, 2);
			return 1;
		}
		if (len > fsize - o - ih) {
			u->printf("rescue: section %s outside the file\n", (const char *)s + 8);
			report(u, "err-outside", (const char *)s + 8, o, len, 2);
			return 1;
		}
		if (len && take(u, pk, (const char *)s + 8, s + ih, len, fo, ps))
			return 1;
		o += ih + len;
	}
	if (i != ns || o != fsize) {
		u->printf("rescue: PAKS layout does not add up\n");
		report(u, "err-paks-layout", 0, i, o, 2);
		return 1;
	}
	return 0;
}

static int check_pak(struct ub *u, u32 fsize, struct sec *out, int *nout)
{
	const u8 *h = MEM(cfg.pak_addr, fsize);
	u32 m = fsize >= 4 ? rd32(h) : 0;
	int i, k;
	u32 j;
	struct pick pk;

	pk.out = out;
	pk.n = pk.have_kernel = pk.have_rootfs = pk.need_kernel = pk.need_rootfs = 0;
	pk.fdt = 0;
	pk.fdt_len = 0;
	for (j = 0; j < cfg.nparts; j++) {
		if (str_eq(cfg.parts[j].name, "kernel", 16)) pk.need_kernel = 1;
		if (str_eq(cfg.parts[j].name, "rootfs", 16)) pk.need_rootfs = 1;
	}
	crc_init();
	if (m == PAK_MAGIC || m == PAK_MAGIC2) {
		if (parse_pak(u, h, fsize, &pk))
			return 1;
	} else if (m == PAKS_MAGIC || m == LOER_MAGIC) {
		if (parse_paks(u, h, fsize, &pk))
			return 1;
	} else {
		u->printf("rescue: not a PAK/PAKS file\n");
		report(u, "err-not-pak", 0, m, fsize, 2);
		return 1;
	}
	if ((pk.need_kernel && !pk.have_kernel) || (pk.need_rootfs && !pk.have_rootfs) || !pk.n) {
		u->printf("rescue: package has no kernel or rootfs\n");
		report(u, "err-no-kernel-rootfs", 0, pk.have_kernel, pk.have_rootfs, 2);
		return 1;
	}
	if (cfg.fdt_match[0] && (!pk.fdt || !find_bytes(pk.fdt, pk.fdt_len, cfg.fdt_match))) {
		u->printf("rescue: package is not for this board (fdt lacks \"%s\")\n", cfg.fdt_match);
		report(u, "err-fdt-board", 0, 0, 0, 0);
		return 1;
	}
	/* write in cfg.parts order (fdt last: the loader needs it, keep its window short) */
	for (i = 1; i < pk.n; i++) {
		struct sec t = out[i];
		k = i;
		while (k > 0 && out[k - 1].p > t.p) {
			out[k] = out[k - 1];
			k--;
		}
		out[k] = t;
	}
	*nout = pk.n;
	return 0;
}

/* Move every image to a 4 KiB aligned place inside the TFTP buffer, padded with 0xff to whole pages
 * (flash sources must be aligned, see above). New places never lie below the old ones, so moving
 * from the last image to the first never overwrites data not yet moved. Needs at most
 * nsec * 8 KiB behind the file. */
static int align_sections(struct ub *u, struct sec *s, int n)
{
	int idx[MAX_SECS], i, k;
	u32 nst[MAX_SECS], end = 0, lim = (u32)cfg.pak_addr + (u32)cfg.pak_max;
	for (i = 0; i < n; i++)
		idx[i] = i;
	for (i = 1; i < n; i++) {                 /* by address */
		int t = idx[i];
		for (k = i; k > 0 && s[idx[k - 1]].addr > s[t].addr; k--)
			idx[k] = idx[k - 1];
		idx[k] = t;
	}
	for (i = 0; i < n; i++) {
		struct sec *x = &s[idx[i]];
		u32 st = x->addr > end ? x->addr : end;
		nst[i] = round_up(st, ALIGN_SEC);
		end = nst[i] + round_up(x->len, ALIGN_SEC);
		if (end > lim || end < nst[i]) {
			u->printf("rescue: no room to align the images\n");
			report(u, "err-align", 0, end, lim, 2);
			return 1;
		}
	}
	for (i = n - 1; i >= 0; i--) {
		struct sec *x = &s[idx[i]];
		u32 j, pad = round_up(x->len, ALIGN_SEC);
		u8 *src = MEM(x->addr, x->len), *dst = MEM(nst[i], pad);
		if (dst != src)
			for (j = x->len; j > 0; j--)        /* dst >= src: copy backwards */
				dst[j - 1] = src[j - 1];
		for (j = x->len; j < pad; j++)
			dst[j] = 0xff;
		x->addr = nst[i];
	}
	return 0;
}

/* tftpboot's size limit is lmb = bd->bi_dram[] (minus reserved regions). Novatek's ARM32 U-Boots do
 * not protect their own stack / heap / code there, so an oversized file overwrote U-Boot and hung the
 * camera. While downloading, every bank that contains the buffer is cut to end at pak_addr + pak_max,
 * so U-Boot stops a too large transfer cleanly. bd_t layout differs between versions: the pairs
 * (start, size) are searched in the first words of bd_t. */
#ifdef HOST_TEST
extern ulong *host_bd(void);
static ulong *get_bd(void) { return host_bd(); }
#elif defined(__aarch64__)
static ulong *get_bd(void)
{
	ulong *gd;
	__asm__ volatile("mov %0, x18" : "=r"(gd));
	return (ulong *)gd[0];
}
#else
static ulong *get_bd(void)
{
	ulong *gd;
	__asm__ volatile("mov %0, r9" : "=r"(gd));
	return (ulong *)gd[0];
}
#endif

#define BD_SCAN 40              /* words of bd_t searched for bi_dram[] */
struct cut { int idx[4]; ulong old[4]; int n; };

static void cut_banks(struct cut *c)
{
	ulong *bd = get_bd();
	ulong lim_end = cfg.pak_addr + cfg.pak_max;
	int i, exact = 0;
	c->n = 0;
	/* exact pair first (start/size known from the device tree), else any plausible bank around the buffer */
	for (i = 0; i + 1 < BD_SCAN && c->n < 4; i++)
		if (cfg.dram_size && bd[i] == cfg.dram_start && bd[i + 1] == cfg.dram_size) {
			c->idx[c->n] = i + 1;
			c->old[c->n++] = bd[i + 1];
			exact = 1;
			i++;
		}
	if (!exact)
		for (i = 0; i + 1 < BD_SCAN && c->n < 4; i++) {
			ulong st = bd[i], sz = bd[i + 1];
			if (!(st & 0xfffff) && !(sz & 0xfffff) && sz >= 0x1000000 && st <= cfg.pak_addr &&
			    st + sz >= lim_end && st + sz > st) {
				c->idx[c->n] = i + 1;
				c->old[c->n++] = sz;
				i++;
			}
		}
	for (i = 0; i < c->n; i++)
		bd[c->idx[i]] = lim_end - bd[c->idx[i] - 1];
}

static void restore_banks(struct cut *c)
{
	ulong *bd = get_bd();
	int i;
	for (i = 0; i < c->n; i++)
		bd[c->idx[i]] = c->old[i];
}

static int tftp_get(struct ub *u)
{
	struct sb s;
	sb_init(&s);
	sb_hex(&s, "tftpboot 0x", (u32)cfg.pak_addr);
	sb_s(&s, " ");
	sb_s(&s, cfg.file);
	return run_s(u, &s);
}

static void setenv_s(struct ub *u, const char *k, const char *v)
{
	struct sb s;
	sb_init(&s);
	sb_s(&s, "setenv ");
	sb_s(&s, k);
	sb_s(&s, " ");
	sb_s(&s, v);
	run_s(u, &s);
}

static void rescue_main(struct ub *u)
{
	static struct sec secs[MAX_SECS];
	int nsec = 0, i, try, failed = 0, r;
	char *fs;
	u32 fsize;
	u8 *h = MEM(cfg.pak_addr, 8);
	struct cut c;

	if (cfg.magic[0] != 'R' || cfg.end_magic != 0x4746434eu || !cfg.nparts)
		return;                               /* not configured: plain boot */
	if (!(cfg.flags & CFG_FLAG_NO_ETHADDR_FIX) && !u->env_get("ethaddr"))
		setenv_s(u, "ethaddr", "02:00:c0:00:00:40");
	if (cfg.cam_ip[0])
		setenv_s(u, "ipaddr", cfg.cam_ip);
	if (cfg.server_ip[0])
		setenv_s(u, "serverip", cfg.server_ip);
	setenv_s(u, "netretry", "no");
	setenv_s(u, "autostart", "no");
	setenv_s(u, "tftptimeout", "1000");
	setenv_s(u, "tftptimeoutcountmax", "2");
	setenv_s(u, "tftpblocksize", "1468");
	{
		char *ip = u->env_get("ipaddr"), *srv = u->env_get("serverip");
		u->printf("rescue v%d (%s): %s -> TFTP %s %s\n", BLOB_VERSION, cfg.name,
			  ip ? ip : "(no ipaddr)", srv ? srv : "(no serverip)", cfg.file);
	}
	/* marker: tells a failed transfer (server there, file too large) from "no server" */
	for (i = 0; i < 8; i++)
		h[i] = 0;
	cut_banks(&c);
	r = tftp_get(u);
	restore_banks(&c);
	if (r != 0) {
		u32 m = rd32(h);
		if (m == PAK_MAGIC || m == PAK_MAGIC2 || m == PAKS_MAGIC || m == LOER_MAGIC) {
			u->printf("rescue: download aborted, file larger than %x bytes?\n", (u32)cfg.pak_max);
			report(u, "err-download", 0, (u32)cfg.pak_max, BLOB_VERSION, 2);
		} else {
			u->printf("rescue: no image, normal boot\n");
		}
		return;
	}
	fs = u->env_get("filesize");
	fsize = fs ? parse_hex(fs) : 0;
	{
		struct sb s;
		sb_init(&s);
		sb_s(&s, "got-v");
		sb_dec(&s, BLOB_VERSION);
		report(u, s.b, 0, fsize, (u32)cfg.pak_addr, 2);
	}
	if (!c.n)
		report(u, "info-nolimit", 0, 0, 0, 0);
	if (!fsize || fsize > cfg.pak_max) {
		u->printf("rescue: bad size %x\n", fsize);
		report(u, "err-size", 0, fsize, (u32)cfg.pak_max, 2);
		return;
	}
	if (check_pak(u, fsize, secs, &nsec))
		return;
	for (i = 0; i < nsec; i++)
		if (secs[i].len > cfg.verify_max) {
			u->printf("rescue: %s is larger than the read-back buffer (%x)\n", secs[i].p->name, (u32)cfg.verify_max);
			report(u, "err-verify-buffer", secs[i].p->name, secs[i].len, (u32)cfg.verify_max, 2);
			return;
		}
	if (align_sections(u, secs, nsec))
		return;
	report(u, "checked", 0, nsec, 0, 1);
	if (flash_prepare(u)) {
		u->printf("rescue: flash init failed\n");
		report(u, "err-flash-init", 0, 0, 0, 0);
		return;
	}
	for (i = 0; i < nsec; i++) {
		const struct cpart *p = secs[i].p;
		int ok = 0;
		/* NAND / eMMC: an image already on flash is not written again (NOR: sf update skips equal
		 * sectors by itself). Never for UBI images: UBI rewrites erase counters and moves blocks at
		 * run time, and the rest of the partition (not compared) may be what is broken. */
		if (cfg.flash != FLASH_NOR && secs[i].len >= 4 && rd32(MEM(secs[i].addr, 4)) != 0x23494255u &&
		    !flash_read(u, p, secs[i].len) &&
		    mem_eq(MEM(cfg.verify_addr, secs[i].len), MEM(secs[i].addr, secs[i].len), secs[i].len)) {
			u->printf("rescue: %s already on flash, skipped\n", p->name);
			report(u, "same", p->name, secs[i].len, 0, 1);
			continue;
		}
		for (try = 0; try < 3 && !ok; try++) {
			u->printf("rescue: %s -> %x, %x bytes (try %d)\n", p->name, p->off, secs[i].len, try + 1);
			report(u, "write", p->name, secs[i].len, try + 1, 2);
			if (flash_write(u, p, secs[i].addr, secs[i].len)) {
				report(u, "err-write", p->name, try + 1, 0, 1);
				continue;
			}
			if (flash_read(u, p, secs[i].len)) {
				report(u, "err-read", p->name, try + 1, 0, 1);
				continue;
			}
			ok = mem_eq(MEM(cfg.verify_addr, secs[i].len), MEM(secs[i].addr, secs[i].len), secs[i].len);
			if (!ok) {
				u->printf("rescue: %s read-back mismatch\n", p->name);
				report(u, "err-verify", p->name, try + 1, 0, 1);
			}
		}
		if (!ok) {
			u->printf("rescue: writing %s FAILED\n", p->name);
			failed = 1;
			break;
		}
	}
	if (failed) {
		u->printf("rescue: *** flash NOT complete, power-cycle to retry ***\n");
		report(u, "done-FAILED", 0, 0, 0, 0);
	} else {
		u->printf("rescue: all sections written and verified, booting\n");
		report(u, "done-ok", 0, nsec, 0, 1);
	}
}

#ifndef HOST_TEST
typedef int (*cmd_fn)(void *cmdtp, int flag, int argc, char *const argv[]);

__attribute__((section(".text.entry")))
int rescue_entry(void *cmdtp, int flag, int argc, char *const argv[])
{
	/* cmdtp is the relocated address of the hooked cmd_tbl entry */
	ulong ro = (ulong)cmdtp - cfg.cmd_entry;
	struct ub u;
	u.run = (int (*)(const char *, int))(cfg.run_command + ro);
	u.printf = (int (*)(const char *, ...))(cfg.printf + ro);
	u.env_get = (char *(*)(const char *))(cfg.env_get + ro);
	rescue_main(&u);
	return ((cmd_fn)(cfg.orig_fn + ro))(cmdtp, flag, argc, argv);
}
#else
void host_rescue(struct ub *u) { rescue_main(u); }
#endif
