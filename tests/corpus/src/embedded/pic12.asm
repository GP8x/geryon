; PIC-12C5xx (12-bit core): pages by STATUS PA0, data banks by FSR, GPIO bit equates
        processor 12c509
        #include <p12c509.inc>
        __CONFIG _MCLRE_OFF & _CP_OFF & _WDT_OFF & _IntRC_OSC

        cblock 0x07
          cnt, tmp
        endc

        org 0x000
        movwf OSCCAL
        goto main
main:
        movlw b'00001000'
        tris GPIO
        clrf GPIO
        bsf GPIO, 1
        bcf GPIO, GP2
        movlw 0x10
        movwf FSR
        clrf INDF
        incf FSR, F
        movlw 0x05
        movwf cnt
loop:
        decfsz cnt, F
        goto loop
        btfsc GPIO, 3
        clrf tmp
        bsf STATUS, PA0
        call page1_sub
        bcf STATUS, PA0
        goto main

        org 0x200
page1_sub:
        movlw 0x0f
        movwf tmp
        bcf STATUS, PA0
        goto back
back:
        retlw 0
        end
