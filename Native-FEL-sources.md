# Native FEL probe sources

Reference sources migrated verbatim from the original public repository. These are not a portable first-root installer. Do not execute a writer without a device-specific verified plan and independent backup.

Pre-cleanup source revision: `fd3918f4be6be1f790e89043a7e09232d72b1150` (provenance identifier only; the main branch history has been reset). Original project code remains under the [MIT license](https://github.com/Dark-V/root_D103CN/blob/payload/LICENSE).

## `research/native_probe/entry.S`

Original source path: `research/native_probe/entry.S` (full listing below).

````asm
.syntax unified
.cpu cortex-a7
.arm
.section .entry,"ax",%progbits
.global _start
.type _start,%function
_start:
    push {r0-r12,lr}
    mrs r4,cpsr
    /* Check the CPU before touching the unproven DRAM stack. Do not disable
     * MMU/caches or change exception vectors to force compatibility. */
    ldr r0,=0x36000
    ldr r1,=0xd1034e50
    str r1,[r0]
    mov r1,#8
    str r1,[r0,#4]
    ldr r1,=0x36200
    ldr r1,[r1,#12]
    str r1,[r0,#8]
    str r4,[r0,#16]
    ldr r1,=0xd1034e5f
    str r1,[r0,#252]
    and r1,r4,#31
    cmp r1,#19
    bne preflight_reject
    mrc p15,0,r1,c1,c0,0
    str r1,[r0,#20]
    tst r1,#0x1000
    bne preflight_reject
    tst r1,#5
    bne preflight_reject
    mrc p15,0,r1,c0,c0,5
    str r1,[r0,#24]
    tst r1,#255
    bne preflight_reject
    cpsid if
    mov r5,sp
    ldr sp,=0x4b030000
    push {r4,r5}
    mov r0,r4
    ldr r3,=probe_main
    blx r3
    pop {r4,r5}
    mov sp,r5
    msr cpsr_cxsf,r4
    pop {r0-r12,pc}
preflight_reject:
    mvn r1,#99
    str r1,[r0,#12]
    mov r1,#0xe0
    str r1,[r0,#4]
    dsb sy
    msr cpsr_cxsf,r4
    pop {r0-r12,pc}
.size _start,.-_start
````

## `research/native_probe/probe.c`

Original source path: `research/native_probe/probe.c` (full listing below).

````c
/* HELD experimental RAM probe. NOT a root/flash/OTA installer.
 * Requires a separately verified fresh DRAM init and image readback.
 * Mode 0: RAM/bootstrap only. Mode 1: one physical NAND page, no NFTL.
 * MMIO behavior, DMA coherency and FEL return remain untested on hardware.
 */
#include <stdint.h>
#define W(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define B 0x4a000000u
#define CTX (B+0xfe5d0u)
#define NSI (B+0xfe5b4u)
#define NDFC 0x04011000u
#define REP ((volatile uint32_t *)0x36000u)
#define CMD ((volatile uint32_t *)0x36200u)
#define DATA 0x4b400040u
#define SPARE 0x4b401040u
#define REQ 0x4b402000u
#define TEMP 0x4b403000u
#define ID (TEMP+0x200u)
typedef int (*f0)(void);
typedef int (*f1)(uint32_t);
typedef int (*f2)(uint32_t,uint32_t);
typedef int (*f3)(uint32_t,uint32_t,uint32_t);
static void zero(uint32_t start,uint32_t end) {
 for(uint32_t p=start;p<end;p+=4)W(p)=0;
}
static uint32_t sum(uint32_t start,uint32_t bytes) {
 uint32_t h=2166136261u;
 for(uint32_t p=start;p<start+bytes;p++)h=(h^*(volatile uint8_t *)(uintptr_t)p)*16777619u;
 return h;
}
static void finish(int error) {
 REP[3]=(uint32_t)error;
 __asm__ volatile("dsb sy; isb":::"memory");
 REP[1]=error?0xe0u:0x90u;
}
void probe_main(uint32_t entry_cpsr) {
 uint32_t sctlr,mpidr;
 __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(sctlr));
 __asm__ volatile("mrc p15,0,%0,c0,c0,5":"=r"(mpidr));
 for(unsigned i=0;i<64;i++)REP[i]=0;
 REP[0]=0xd1034e50u;REP[1]=0x10;REP[2]=CMD[3];
 REP[4]=entry_cpsr;REP[5]=sctlr;REP[6]=mpidr;REP[63]=0xd1034e5fu;
 /* No attempt to change MMU/cache/security world or move exception vectors. */
 if((entry_cpsr&31)!=19 || (sctlr&0x1005u) || (mpidr&0xffu)) {finish(-100);return;}
 if(CMD[0]!=0xd1034e43u || CMD[1]!=1 || CMD[2]>1 || CMD[4]!=4224u || CMD[5] || CMD[6] || CMD[7]) {finish(-101);return;}
 REP[7]=CMD[2];REP[8]=CMD[4];
 /* Linked-address use: no relocation. Raw relocation records are intentionally
  * discarded by BSS clear only AFTER the original image is uploaded/verified. */
 zero(B+0xc467cu,B+0x100d70u);
 ((f2)(B+0x1449cu))(0x4b100000u,0x200000u);
 ((f0)(B+0x5950u))();
 if(((f1)(B+0x5a28u))(0x4b500000u)) {finish(-102);return;}
 W(B+0xad828u)=0x4b520000u;
 REP[9]=W(B+0xc4ce4u);REP[10]=W(B+0xc4cdcu);
 REP[11]=W(B+0xad750u+0x1cu);REP[12]=W(B+0xad828u);
 REP[1]=0x20;
 if(CMD[2]==0) {finish(0);return;} /* No controller/MMIO in bootstrap mode. */
 ((f0)(B+0x7123cu))();
 if(((f1)(B+0x767acu))(CTX)) {finish(-103);return;}
 REP[1]=0x30;
 int result=((f1)(B+0x78eecu))(CTX);
 REP[13]=(uint32_t)result;REP[14]=W(NDFC+0xc00u);
 /* Factory controller init discards reset errors. Refuse stuck reset. */
 if(result || (REP[14]&2)) {finish(-104);return;}
 zero(TEMP,TEMP+0x240u);W(TEMP+0x104u)=CTX;
 result=((f2)(B+0x73568u))(TEMP,0);
 if(result) {finish(-105);return;}
 result=((f3)(B+0x737c0u))(TEMP,0,ID);
 REP[15]=W(ID);REP[16]=W(ID+4);
 if(result || REP[15]!=0x1590da98u || REP[16]!=0x00081676u) {finish(-106);return;}
 REP[1]=0x40;
 result=((f2)(B+0x758d4u))(NSI,CTX);
 uint32_t nci=W(NSI+8);
 REP[17]=(uint32_t)result;REP[18]=nci;
 if(result || W(NSI)!=1 || W(CTX+0xcu)!=1 || nci!=B+0xff6dcu) {finish(-107);return;}
 if(W(nci+0x18)!=2048 || W(nci+0x1c)!=4 || W(nci+0x20)!=64 ||
    W(nci+0xb8)!=3 || W(nci+0x104)!=CTX || W(nci+0x108)!=B+0xc1f84u) {finish(-108);return;}
 W(B+0xff6d8u)=NSI;
 ((f0)(B+0x7c134u))();
 for(uint32_t p=DATA-64;p<DATA+2048+64;p++)*(volatile uint8_t *)(uintptr_t)p=0xcdu;
 for(uint32_t p=SPARE-64;p<SPARE+8+64;p++)*(volatile uint8_t *)(uintptr_t)p=0xcdu;
 W(REQ)=0;W(REQ+4)=66;W(REQ+8)=0;W(REQ+12)=4;
 W(REQ+16)=DATA;W(REQ+20)=SPARE;W(REQ+24)=8;
 REP[1]=0x50;
 result=((f1)(B+0x7a52cu))(REQ);
 REP[19]=(uint32_t)result;REP[20]=W(NDFC);REP[21]=W(NDFC+0x34u);
 for(unsigned i=0;i<64;i++) {
  if(*(volatile uint8_t *)(uintptr_t)(DATA-64+i)!=0xcd ||
     *(volatile uint8_t *)(uintptr_t)(DATA+2048+i)!=0xcd ||
     *(volatile uint8_t *)(uintptr_t)(SPARE-64+i)!=0xcd ||
     *(volatile uint8_t *)(uintptr_t)(SPARE+8+i)!=0xcd) {finish(-109);return;}
 }
 if(result) {finish(result);return;} /* ECC-limit 10 is not silently accepted. */
 if(((REP[20]>>24)&15)!=15 || (REP[21]&0x21u)) {finish(-110);return;}
 REP[22]=sum(DATA,2048);REP[23]=sum(SPARE,8);REP[24]=2048;REP[25]=8;
 finish(0);
 /* Deliberately no NAND_close/NFTL/flush/secure-storage/format/program/erase.
  * Controller/clocks are not restored; a fresh FEL power cycle is required
  * before any further hardware operation. No automatic retry is provided. */
}
````

## `research/native_probe/probe.ld`

Original source path: `research/native_probe/probe.ld` (full listing below).

````text
ENTRY(_start)
SECTIONS {
 . = 0x28000;
 .entry : { KEEP(*(.entry)) }
 . = 0x4b000000;
 .text : ALIGN(4) { *(.text*) }
 .rodata : ALIGN(4) { *(.rodata*) }
 .data : ALIGN(4) { *(.data*) }
 .bss (NOLOAD) : ALIGN(4) { *(.bss*) *(COMMON) }
 __end = .;
 /DISCARD/ : { *(.comment) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
ASSERT(SIZEOF(.entry) <= 256, "SRAM entry too large")
ASSERT(__end <= 0x4b010000, "worker exceeds reservation")
ASSERT(SIZEOF(.bss) == 0, "unexpected worker BSS")
````
