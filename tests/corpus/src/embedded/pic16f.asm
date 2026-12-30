; PIC-16F (enhanced mid-range): banks by BSR (MOVLB), BRW computed jumps, far calls through
; PCLATH
        processor 16f1827
        #include <p16f1827.inc>
        __CONFIG _CONFIG1, _FOSC_INTOSC & _WDTE_OFF
        __CONFIG _CONFIG2, _LVP_OFF

        cblock 0x70
          count, temp, idx
        endc

        org 0x0000
        goto main

        org 0x0004
        bcf INTCON, TMR0IF
        retfie

main:
        movlb 1
        clrf TRISB
        movlb 3
        clrf ANSELB
        movlb 0
        clrf PORTB
        movlw 0x08
        movwf count
loop:
        movf idx, W
        call table
        movwf PORTB
        incf idx, F
        movlp HIGH far_sub
        call far_sub
        movlp 0
        decfsz count, F
        goto loop
        movf idx, W
        andlw 0x01
        brw
        goto even
        goto odd
even:
        movlw 0x10
        goto main
odd:
        movlw 0x20
        goto main

table:
        brw
        retlw 0x11
        retlw 0x22
        retlw 0x33

        org 0x0800
far_sub:
        movlb 2
        movwf LATB
        movlb 0
        return
        end
