; PIC-16C5x (12-bit core, 2K words): pages by STATUS PA0 and PA1, data banks by FSR bits 5 and 6,
; the reset vector at the last word
        processor 16c57
        #include <p16c57.inc>
        __CONFIG _CP_OFF & _WDT_OFF & _HS_OSC

        cblock 0x08
          cnt, tmp
        endc

        org 0x000
main:
        clrw
        tris PORTB
        movlw 0x30
        movwf FSR
        movf 0x12, W
        bsf FSR, 5
        movwf 0x13
        bcf FSR, 6
        clrf 0x14
        decf FSR, F
        movlw 0x03
        movwf cnt
loop:
        decfsz cnt, F
        goto loop
        bsf STATUS, PA1
        call page2_sub
        bcf STATUS, PA1
        movlw 0x60
        movwf STATUS
        goto main

        org 0x400
page2_sub:
        movlw 0x0a
        movwf tmp
        retlw 1

        org 0x7FF
        goto main
        end
