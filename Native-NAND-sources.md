# Native NAND backend and guarded writer sources

Reference sources migrated verbatim from the original public repository. These are not a portable first-root installer. Do not execute a writer without a device-specific verified plan and independent backup.

Pre-cleanup source revision: `fd3918f4be6be1f790e89043a7e09232d72b1150` (provenance identifier only; the main branch history has been reset). Original project code remains under the [MIT license](https://github.com/Dark-V/root_D103CN/blob/payload/LICENSE).

## `research/native_metadata/checked_begin_status.S`

Original source path: `research/native_metadata/checked_begin_status.S` (full listing below).

````asm
/* ONLY for the exact pinned BEGIN stack frame at 4a07a638.
 * Replace BL at 4a07a6a0 with BL 4b010000 in a HELD RAM candidate.
 * This preserves the original STATUS check and aborts BEGIN on failure,
 * before DMA/ECC/PROGRAM setup. Never patch a persistent boot image.
 */
.syntax unified
.arm
.section .begin_status,"ax",%progbits
.global checked_begin_status
.type checked_begin_status,%function
checked_begin_status:
 push {r3,lr}              /* Keep original BEGIN frame and 8-byte alignment. */
 ldr ip, status_target
 blx ip
 cmp r0,#0
 pop {r3,lr}
 bxeq lr                  /* Normal BEGIN resumes at 4a07a6a4. */
 mov r6,r0                /* BEGIN epilogue returns r6. */
 ldr pc, begin_failure_exit
status_target: .word 0x4a073694
begin_failure_exit: .word 0x4a07a8d0
.size checked_begin_status,.-checked_begin_status
````

## `research/native_metadata/checked_paired_program.c`

Original source path: `research/native_metadata/checked_paired_program.c` (full listing below).

````c
/* HELD two-plane callback. No bootstrap, USB, erase or hardware permission.
 * Factory modes: BEGIN(req,1), END(req), BEGIN(req,2), END(req).
 * No STATUS/READ may be inserted between the two halves. A failed/ambiguous
 * half poisons the whole session; this does NOT promise physical atomicity.
 * This ABI deliberately has a different state magic from the old writer.
 */
#include <stdint.h>
#define W(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define BYTE(a) (*(volatile uint8_t *)(uintptr_t)(a))
#define B 0x4a000000u
#define CTX (B+0xfe5d0u)
#define NSI (B+0xfe5b4u)
#define NCI (B+0xff6dcu)
#define DATA 0x4b400040u
#define SPARE 0x4b401040u
#define REQ 0x4b402000u
#define VERIFY 0x4b404040u
#define VERIFY_SPARE 0x4b405040u
#define STATE 0x4b406000u
#define MAGIC 0xd1035751u
typedef int (*f1)(uint32_t);
typedef int (*f2)(uint32_t,uint32_t);
struct state { uint32_t magic,remaining,attempts,phase; int32_t result;
               uint32_t poisoned,begin_calls,verified; };
static int fail(struct state *s,int error) {
 s->result=error;s->poisoned=1;s->remaining=0;return error;
}
static int input(uint32_t p,uint32_t size) {
 return p>=0x4b100000u && p<=0x4b300000u-size;
}
static int guards(uint32_t p,uint32_t size) {
 for(uint32_t i=0;i<64;i++)
  if(BYTE(p-64+i)!=0xcd || BYTE(p+size+i)!=0xcd)return -1;
 return 0;
}
static int all_guards(void) {
 return guards(DATA,2048) || guards(SPARE,8) ||
        guards(VERIFY,2048) || guards(VERIFY_SPARE,8);
}
static int cleanup(void) {
 return W(CTX+0x4a4) || W(CTX+0x4e4) || (W(0x04011034u)&0x21u) ||
        ((W(0x04011000u)>>24)&15u)!=15u;
}
static uint8_t spare_byte(uint32_t p,uint32_t plane,uint32_t i) {
 return plane ? (i?BYTE(p+7+i):255) : BYTE(p+i);
}
static void request(uint32_t block,uint32_t page,uint32_t main,uint32_t spare) {
 W(REQ)=0;W(REQ+4)=block;W(REQ+8)=page;W(REQ+12)=4;
 W(REQ+16)=main;W(REQ+20)=spare;W(REQ+24)=8;
}
int checked_paired_program(uint32_t chip,uint32_t block,uint32_t page,
                           uint32_t sectors,uint32_t main,uint32_t spare) {
 struct state *s=(struct state *)(uintptr_t)STATE;
 if(chip || block<33 || block>=1024 || page>=64 || sectors!=8 ||
    !input(main,4096) || !(input(spare,16) ||
       (spare>=0x4b020000u && spare<=0x4b030000u-16)) ||
    !(main+4096<=spare || spare+16<=main))return fail(s,-460);
 if(s->magic!=MAGIC || s->remaining<2 || s->remaining>4096 ||
    s->attempts>4096-s->remaining || s->poisoned ||
    (s->phase && s->phase!=8) || s->begin_calls>s->attempts ||
    s->verified>s->begin_calls)return fail(s,-461);
 if(BYTE(spare)!=255)return fail(s,-462);
 /* Host still MUST hash/pin the full RAM image and constrain logical writes. */
 if(W(B+0x7a638)!=0xe59f329cu || W(B+0x7a52c)!=0xe59f30f4u ||
    W(B+0x73694)!=0xe92d4037u || W(B+0x789c8)!=0xe8bd8070u ||
    W(B+0x789f0)!=0xe8bd8070u || W(B+0x78a64)!=0xe1a00000u ||
    W(B+0x7a6a0)!=0xeb3e5656u || W(0x4b010000u)!=0xe92d4008u)
  return fail(s,-463);
 if(W(B+0xff6d8)!=NSI || W(NSI)!=1 || W(NSI+8)!=NCI ||
    W(NCI+0x18)!=2048 || W(NCI+0x1c)!=4 || W(NCI+0x20)!=64 ||
    W(NCI+0x28)!=1 || W(NCI+0xb8)!=3 || W(NCI+0xec)!=8 ||
    W(NCI+0xf4) || W(NCI+0xf8) || W(NCI+0xfc) ||
    W(NCI+0x104)!=CTX || W(NCI+0x108)!=B+0xc1f84u ||
    W(CTX+0x49c)!=1 || W(CTX+0x1c))return fail(s,-464);
 if(all_guards())return fail(s,-465);
 s->remaining-=2;s->attempts+=2;s->phase=1;s->result=0;
 int r=((f1)(B+0x73694u))(NCI);
 if(r)return fail(s,r);
 for(uint32_t plane=0;plane<2;plane++) {
  for(uint32_t i=0;i<2048;i++)BYTE(DATA+i)=BYTE(main+plane*2048+i);
  for(uint32_t i=0;i<8;i++)BYTE(SPARE+i)=spare_byte(spare,plane,i);
  request(block*2+plane,page,DATA,SPARE);
  s->phase=2+plane;s->begin_calls++;
  r=((f2)(B+0x7a638u))(REQ,plane+1);
  if(r)return fail(s,r);
  r=((f1)(B+0x7a8ecu))(REQ);
  if(r)return fail(s,r);
  if(cleanup())return fail(s,-466);
  /* No flash command between END(mode 1) and BEGIN(mode 2). */
 }
 s->phase=4;r=((f1)(B+0x73694u))(NCI);
 if(r)return fail(s,r);
 for(uint32_t plane=0;plane<2;plane++) {
  request(block*2+plane,page,VERIFY,VERIFY_SPARE);s->phase=5+plane;
  r=((f1)(B+0x7a52cu))(REQ);
  if(r)return fail(s,r);
  if(cleanup())return fail(s,-466);
  if(all_guards())return fail(s,-465);
  for(uint32_t i=0;i<2048;i++)
   if(BYTE(VERIFY+i)!=BYTE(main+plane*2048+i))return fail(s,-467);
  for(uint32_t i=0;i<8;i++)
   if(BYTE(VERIFY_SPARE+i)!=spare_byte(spare,plane,i))return fail(s,-468);
  s->verified++;
 }
 s->phase=8;s->result=0;return 0;
}
````

## `research/native_metadata/checked_paired_program.ld`

Original source path: `research/native_metadata/checked_paired_program.ld` (full listing below).

````text
ENTRY(checked_paired_program)
SECTIONS {
 . = 0x4b010000;
 .begin_status : { *(.begin_status) }
 . = 0x59240000;
 .text : { *(.text*) }
 .rodata : { *(.rodata*) }
 .data : { *(.data*) }
 .bss : { *(.bss*) *(COMMON) }
 /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }
}
````

## `research/native_metadata/core.c`

Original source path: `research/native_metadata/core.c` (full listing below).

````c
/* RAM-only, READ-ONLY metadata/NFTL adapter. No hardware entry point.
 * Requires a separately initialized/pinned factory physical page reader,
 * verified 32-KiB boot-info in RAM, original U-Boot BSS/heap/config setup.
 * Not an installer. No program, erase, badmark, flush or close is exposed.
 */
#include <stdint.h>
#define B 0x4a000000u
#define W(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define H(a) (*(volatile uint16_t *)(uintptr_t)(a))
typedef uint32_t (*f1)(uint32_t);
typedef int (*f4)(uint32_t,uint32_t,uint32_t,uint32_t);
struct parameters {
 uint32_t boot,info,request,main,spare,raw_reader;
 uint32_t context,partition,physical,reads,write_attempts,stage;
};
static struct parameters *active;
static void fill(uint32_t p,uint32_t n,uint8_t value) {
 for(uint32_t i=0;i<n;i++)*(volatile uint8_t *)(uintptr_t)(p+i)=value;
}
static void copy(uint32_t dst,uint32_t src,uint32_t n) {
 for(uint32_t i=0;i<n;i++)*(volatile uint8_t *)(uintptr_t)(dst+i)=*(volatile uint8_t *)(uintptr_t)(src+i);
}
static int deny(void) {active->write_attempts++;return -1;}
static int raw_row(uint32_t row) {
 if(row>=131072)return -213;
 uint32_t r=active->request;
 W(r)=0;W(r+4)=row/64;W(r+8)=row%64;W(r+12)=4;
 W(r+16)=active->main;W(r+20)=active->spare;W(r+24)=8;
 int result=(int)((f1)(uintptr_t)active->raw_reader)(r);
 active->reads++;
 return result;
}
int metadata_load_boot(struct parameters *p) {
 active=p;p->context=0;p->partition=0;p->physical=0;
 p->reads=0;p->write_attempts=0;p->stage=0;
 if(p->raw_reader!=B+0x7a52cu || (p->request&63) || (p->main&63) || (p->spare&63))return -211;
 const uint32_t starts[4]={1216,1984,2752,3520};
 for(unsigned c=0;c<4;c++)for(unsigned page=0;page<16;page++) {
  int result=raw_row(starts[c]+page);
  if(result)return result;
  uint32_t expected=p->boot+page*2048;
  if(!c)copy(expected,p->main,2048);
  else for(unsigned i=0;i<2048;i++)
   if(*(volatile uint8_t *)(uintptr_t)(expected+i)!=*(volatile uint8_t *)(uintptr_t)(p->main+i))return -212;
 }
 if(W(p->boot)!=0xaa55a5a5u || W(p->boot+4)!=32768)return -214;
 p->stage=1;
 return 0;
}
static int super_read(uint32_t chip,uint32_t block,uint32_t page,uint32_t sectors,uint32_t data,uint32_t spare) {
 if(chip || block<33 || block>=1024 || page>=64 || (sectors && sectors!=8))return -201;
 for(uint32_t plane=0;plane<2;plane++) {
  int result=raw_row((block*2+plane)*64+page);
  if(result)return result; /* ECC warning/error is not silently accepted. */
  if(data)copy(data+plane*2048,active->main,2048);
  if(spare) {
   if(!plane)copy(spare,active->spare,8);
   else {copy(spare+8,active->spare+1,7);*(volatile uint8_t *)(uintptr_t)(spare+15)=255;}
  }
 }
 return 0;
}
static uint32_t alloc(uint32_t bytes) {
 return ((f1)(B+0x56f70u))(bytes);
}
int metadata_open(struct parameters *p) {
 active=p;p->context=0;p->partition=0;p->physical=0;
 p->reads=0;p->write_attempts=0;p->stage=1;
 if(p->raw_reader!=B+0x7a52cu || (p->request&63) || (p->main&63) || (p->spare&63) ||
    W(p->boot)!=0xaa55a5a5u || W(p->boot+4)!=32768 || W(p->boot+0x18)!=33 ||
    W(p->boot+0x204)!=11 || W(p->boot+0x30)!=0x63726365u)return -202;
 uint32_t info=p->info;
 fill(info,0x9c4,0);
 H(info)=0;H(info+2)=8;H(info+4)=16;H(info+6)=64;H(info+8)=1024;H(info+10)=1;
 W(info+0x9b4)=10000;W(info+0x9b8)=1;W(info+0x9c0)=p->boot;
 W(B+0xfe5a8u)=p->boot;
 const uint32_t slots[4]={0x30,0x28,0x2c,0x34};
 const uint32_t sizes[4]={4096,2048,4096,0xd88};
 for(unsigned i=0;i<4;i++) {
  uint32_t memory=alloc(sizes[i]);
  if(!memory)return -203;
  W(info+slots[i])=memory;fill(memory,sizes[i],255);
 }
 p->stage=2;
 /* Existing valid captured metadata path of the original factory routine.
  * Deliberately no secure-storage probe/update or blank-NAND provisioning.
  */
 if(((f4)(B+0x705c0u))(info,0,33,0))return -204;
 uint32_t physical=W(info+0x38);
 if(!physical || W(physical+0x30) || H(physical+0x1c)!=33 ||
    H(physical+0x1e) || H(physical+0x20)!=1023 || H(physical+0x22) ||
    H(physical+0xa)!=991 || W(physical+0x18)!=462848)return -205;
 p->physical=physical;
 W(physical+0x38)=(uint32_t)(uintptr_t)super_read;
 W(physical+0x3c)=(uint32_t)(uintptr_t)deny;
 W(physical+0x40)=(uint32_t)(uintptr_t)deny;
 uint32_t partition=((f1)(B+0x6c630u))(physical);
 if(!partition)return -206;
 p->partition=partition;
 /* Defense in depth: reject at public partition callbacks as well. */
 W(partition+0x54)=(uint32_t)(uintptr_t)deny;
 W(partition+0x5c)=(uint32_t)(uintptr_t)deny;
 W(partition+0x64)=(uint32_t)(uintptr_t)deny;
 uint32_t context=alloc(0x48);
 if(!context)return -207;
 fill(context,0x48,0);W(context+4)=partition;p->stage=3;
 if(((f4)(B+0x6bd7cu))(context,0,0,0))return -208;
 p->context=context;p->stage=4;
 if(p->write_attempts)return -209;
 return 0;
}
int metadata_read(struct parameters *p,uint32_t sector,uint32_t count,uint32_t buffer) {
 if(active!=p || p->stage!=4 || !p->context || p->write_attempts || !count ||
    sector>=462848 || count>462848-sector)return -210;
 return ((f4)(uintptr_t)W(p->context+0x28))(p->context,sector,count,buffer);
}
````

## `research/native_metadata/core.ld`

Original source path: `research/native_metadata/core.ld` (full listing below).

````text
ENTRY(metadata_open)
SECTIONS {
 . = 0x59200000;
 .text : { *(.text*) }
 .rodata : { *(.rodata*) }
 .data : { *(.data*) }
 .bss : { *(.bss*) *(COMMON) }
 /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }
}
````

## `research/native_metadata/uart_install_probe.c`

Original source path: `research/native_metadata/uart_install_probe.c` (full listing below).

````c
/* Two explicit hardware phases. PREPARE never enables writing. APPLY uses the
 * already initialized, nonce-bound context; never reinitializes or auto-retries.
 * No Linux, erase, boot/rootfs replacement or emulator dependency.
 */
#define probe_main physical_probe_main
#include "../native_probe/probe.c"
#undef probe_main
#define P 0x4b54b000u
#define BOOT 0x4b540040u
#define INFO 0x4b54a000u
#define BEFORE 0x4b550040u
#define AFTER 0x4b552040u
#define CHECK 0x4b554040u
#define VERIFY 0x4b404040u
#define VERIFY_SPARE 0x4b405040u
#define SESSION 0x4b570000u
#define PROGRAM_STATE 0x4b406000u
static void pattern(uint32_t at,uint32_t count) {
 for(uint32_t i=0;i<count;i++)*(volatile uint8_t *)(uintptr_t)(at+i)=0xcd;
}
static int same(uint32_t a,uint32_t b,uint32_t count) {
 for(uint32_t i=0;i<count;i++)
  if(*(volatile uint8_t *)(uintptr_t)(a+i)!=*(volatile uint8_t *)(uintptr_t)(b+i))return 0;
 return 1;
}
static int guard(uint32_t at,uint32_t count) {
 for(uint32_t i=0;i<64;i++)
  if(*(volatile uint8_t *)(uintptr_t)(at-64+i)!=0xcd ||
     *(volatile uint8_t *)(uintptr_t)(at+count+i)!=0xcd)return -1;
 return 0;
}
static int guards(void) {
 return guard(BOOT,32768) || guard(BEFORE,4096) || guard(AFTER,4096) ||
        guard(CHECK,4096) || guard(DATA,2048) || guard(SPARE,8) ||
        guard(VERIFY,2048) || guard(VERIFY_SPARE,8);
}
static void prepare(uint32_t cpsr) {
 physical_probe_main(cpsr);
 if(REP[1]!=0x90 || REP[3] || REP[7]!=1)return;
 W(SESSION)=0;W(SESSION+8)=0;REP[7]=4;REP[1]=0x60;
 pattern(BOOT-64,32768+128);pattern(CHECK-64,4096+128);
 pattern(VERIFY-64,2048+128);pattern(VERIFY_SPARE-64,8+128);
 zero(P,P+48);
 W(P)=BOOT;W(P+4)=INFO;W(P+8)=REQ;W(P+12)=DATA;W(P+16)=SPARE;W(P+20)=B+0x7a52cu;
 int r=((f1)(METADATA_LOAD_BOOT))(P);REP[36]=(uint32_t)r;REP[28]=W(P+36);
 if(r){finish(r);return;}
 if(REP[28]!=64 || guards()){finish(-601);return;}
 REP[1]=0x68;r=((f1)(METADATA_OPEN))(P);REP[37]=(uint32_t)r;REP[27]=W(P+44);
 if(r){finish(r);return;}
 REP[1]=0x70;
 r=((int(*)(uint32_t,uint32_t,uint32_t,uint32_t))(METADATA_READ))(P,293760,8,CHECK);
 REP[38]=(uint32_t)r;REP[29]=sum(CHECK,4096);REP[30]=W(P+40);
 if(r){finish(r);return;}
 if(guards() || REP[30] || !same(CHECK,BEFORE,4096)){finish(-602);return;}
 if(!same(BEFORE,AFTER,3072) || !same(BEFORE+3214,AFTER+3214,4096-3214)){
  finish(-603);return;
 }
 const uint32_t offsets[15]={0x18,0x1c,0x20,0x24,0x28,0xb0,0xb8,0xc0,0xec,0xf4,0xf8,0xfc,0x104,0x108,0x10c};
 for(unsigned i=0;i<15;i++)REP[44+i]=W(B+0xff6dcu+offsets[i]);
 REP[59]=W(B+0xff6d8u);REP[60]=W(NSI);REP[61]=W(CTX+0x49cu);REP[62]=W(CTX+0x1cu);
 W(SESSION+4)=CMD[3];W(SESSION+12)=sum(BEFORE,4096);W(SESSION+16)=sum(AFTER,4096);
 W(SESSION)=0xd1034950u;
 __asm__ volatile("dsb sy":::"memory");finish(0);
}
static void apply(uint32_t cpsr) {
 for(unsigned i=0;i<64;i++)REP[i]=0;
 REP[0]=0xd1034e50u;REP[1]=0x78;REP[2]=CMD[3];REP[4]=cpsr;REP[7]=5;REP[63]=0xd1034e5fu;
 if(CMD[0]!=0xd1034957u || CMD[1]!=1 || CMD[2]!=2 || CMD[4]!=293760u ||
    CMD[7]!=(~CMD[3]) || W(SESSION)!=0xd1034950u || W(SESSION+4)!=CMD[3] ||
    W(SESSION+8) || W(SESSION+12)!=CMD[5] || W(SESSION+16)!=CMD[6] ||
    sum(BEFORE,4096)!=CMD[5] || sum(AFTER,4096)!=CMD[6] || guards()){
  finish(-604);return;
 }
 W(SESSION+8)=1;REP[1]=0x80;
 __asm__ volatile("dsb sy":::"memory");
 int r=((int(*)(uint32_t,uint32_t))(WRITER_APPLY))(P,293760);
 for(unsigned i=0;i<8;i++)REP[32+i]=W(WRITER_REPORT+i*4);
 for(unsigned i=0;i<8;i++)REP[40+i]=W(PROGRAM_STATE+i*4);
 REP[27]=W(P+44);REP[29]=sum(CHECK,4096);REP[30]=W(P+40);
 REP[23]=W(REQ+4);REP[24]=W(REQ+8);
 if(!r && guards())r=-605;
 finish(r);
}
void probe_main(uint32_t entry_cpsr) {
 if(CMD[0]==0xd1034957u)apply(entry_cpsr);else prepare(entry_cpsr);
}
````

## `research/native_metadata/writer_paired.c`

Original source path: `research/native_metadata/writer_paired.c` (full listing below).

````c
/* Separate HELD logical writer using checked paired PROGRAM, not two single
 * page operations. No USB entry, erase or hardware authorization. The original
 * read-only core and old writer remain unchanged and separately hash-pinned.
 */
#include "core.c"
#define PADDR 0x4b54b000u
#define BEFORE 0x4b550040u
#define AFTER 0x4b552040u
#define CHECK 0x4b554040u
#define PROGRAM_STATE 0x4b406000u
static uint32_t writer_used;
volatile uint32_t writer_report[8];
static int equal(uint32_t a,uint32_t b,uint32_t n) {
 for(uint32_t i=0;i<n;i++)
  if(*(volatile uint8_t *)(uintptr_t)(a+i)!=*(volatile uint8_t *)(uintptr_t)(b+i))return 0;
 return 1;
}
static int ptr(uint32_t p,uint32_t n) {
 return p>=0x4b100000u && p<=0x4b300000u-n;
}
static void disable_writer(struct parameters *p) {
 W(p->physical+0x3c)=(uint32_t)(uintptr_t)deny;
 W(p->partition+0x5c)=(uint32_t)(uintptr_t)deny;
}
static int failed(struct parameters *p,int result) {
 disable_writer(p);writer_report[1]=(uint32_t)result;return result;
}
int writer_apply(struct parameters *p,uint32_t sector) {
 if((uintptr_t)p!=PADDR || active!=p || writer_used || p->stage!=4 ||
    !ptr(p->context,0x48) || !ptr(p->partition,0x68) || !ptr(p->physical,0x44) ||
    p->write_attempts || sector!=293760u)return -501;
 if(W(p->context+0x28)!=B+0x6bd1cu || W(p->context+0x2c)!=B+0x6bd14u ||
    W(p->context+0x30)!=B+0x6bd04u || W(p->context+0x34)!=B+0x6bd0cu ||
    W(p->partition+0x54)!=(uint32_t)(uintptr_t)deny ||
    W(p->partition+0x64)!=(uint32_t)(uintptr_t)deny ||
    W(p->physical+0x40)!=(uint32_t)(uintptr_t)deny)return -502;
 writer_used=1;
 for(unsigned i=0;i<8;i++)writer_report[i]=0;
 writer_report[0]=1;
 int result=metadata_read(p,sector,8,CHECK);
 if(result)return failed(p,result);
 if(!equal(CHECK,BEFORE,4096))return failed(p,-503);
 /* Only the existing 142-byte file prefix can differ. */
 if(!equal(BEFORE,AFTER,3072) || !equal(BEFORE+3214,AFTER+3214,4096-3214))
  return failed(p,-504);
 W(PROGRAM_STATE)=0xd1035751u;W(PROGRAM_STATE+4)=2;
 for(uint32_t i=8;i<32;i+=4)W(PROGRAM_STATE+i)=0;
 W(p->physical+0x3c)=0x59240000u;
 W(p->partition+0x5c)=B+0x6c54cu;
 writer_report[0]=2;
 result=((f4)(uintptr_t)W(p->context+0x2c))(p->context,sector,8,AFTER);
 writer_report[2]=(uint32_t)result;
 if(result || p->write_attempts || W(PROGRAM_STATE+20))return failed(p,result?result:-505);
 writer_report[0]=3;
 result=((int(*)(uint32_t,uint32_t))(uintptr_t)W(p->context+0x30))(p->context,1000);
 writer_report[3]=(uint32_t)result;
 if(result || p->write_attempts || W(PROGRAM_STATE+20))return failed(p,result?result:-506);
 writer_report[0]=4;disable_writer(p);
 if(W(PROGRAM_STATE+4) || W(PROGRAM_STATE+8)!=2 || W(PROGRAM_STATE+12)!=8 ||
    W(PROGRAM_STATE+24)!=2 || W(PROGRAM_STATE+28)!=2)return failed(p,-507);
 result=metadata_read(p,sector,8,CHECK);
 if(result || !equal(CHECK,AFTER,4096))return failed(p,result?result:-508);
 writer_report[0]=5;writer_report[4]=p->write_attempts;writer_report[5]=2;
 return 0;
}
````

## `research/native_metadata/writer_paired.ld`

Original source path: `research/native_metadata/writer_paired.ld` (full listing below).

````text
ENTRY(writer_apply)
SECTIONS {
 . = 0x59250000;
 .text : { *(.text*) }
 .rodata : { *(.rodata*) }
 .data : { *(.data*) }
 .bss : { *(.bss*) *(COMMON) }
 /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }
}
````
