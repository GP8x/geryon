; HCS12: functions returning by RTS (near) and RTC (banked), for HCS12 Calling Convention
        .sect .text
        .globl _start
_start:
        lds     #0x3fff
        jsr     near_a
        call    banked_b, 0x30
        jsr     near_c
        bra     _start

        .globl near_a
near_a:
        ldaa    #1
        staa    0x1000
        rts

        .globl banked_b
banked_b:
        ldab    #2
        stab    0x1001
        rtc

        .globl near_c
near_c:
        ldaa    0x1000
        beq     near_c_out
        rts
near_c_out:
        ldab    #3
        rts
