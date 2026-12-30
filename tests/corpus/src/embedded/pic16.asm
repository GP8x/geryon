; PIC-16 (mid-range): banks by STATUS RP0, far calls through PCLATH, computed gotos on PCL,
; skips (for the PIC-16 Constant Reference and PIC Switch Tables analyzers)
        processor 16f877a
        #include <p16f877a.inc>
        __CONFIG _CP_OFF & _WDT_OFF & _HS_OSC & _LVP_OFF

        cblock 0x20
          count, temp, idx, saved
        endc

        org 0x0000
        goto main

        org 0x0004
isr:
        movwf saved
        bcf INTCON, T0IF
        movf saved, W
        retfie

main:
        bsf STATUS, RP0
        clrf TRISB
        movlw 0x07
        movwf ADCON1
        bcf STATUS, RP0
        clrf PORTB
        movlw 0x10
        movwf count
loop:
        movf idx, W
        call lookup
        movwf PORTB
        incf idx, F
        movlw HIGH far_sub
        movwf PCLATH
        call far_sub
        clrf PCLATH
        decfsz count, F
        goto loop
        movf idx, W
        andlw 0x03
        call dispatch
        movlw 0x40
        movwf FSR
        clrf INDF
        incf FSR, F
        bsf STATUS, IRP
        clrf INDF
        bcf STATUS, IRP
        goto main

lookup:
        addwf PCL, F
        retlw 0x3f
        retlw 0x06
        retlw 0x5b
        retlw 0x4f

dispatch:
        addwf PCL, F
        goto case0
        goto case1
        goto case2
        goto case3
case0:
        movlw 1
        goto done
case1:
        movlw 2
        goto done
case2:
        movlw 3
        goto done
case3:
        movlw 4
done:
        movwf temp
        return

        org 0x0800
far_sub:
        movlw 0x55
        movwf temp
        btfss temp, 0
        return
        incf temp, F
        bsf STATUS, RP1
        movwf EEDATA
        bcf STATUS, RP1
        return
        end
