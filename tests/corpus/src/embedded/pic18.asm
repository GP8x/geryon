; PIC-18: banks by BSR (MOVLB), SFR bit equates, MOVFF, LFSR, skips over one- and two-word
; instructions, a computed jump on PCL
        processor 18f452
        #include <p18f452.inc>
        config OSC = HS, WDT = OFF, LVP = OFF

        org 0x0000
        goto main

        org 0x0008
        goto high_isr

        org 0x0018
        goto low_isr

main:
        movlb 1
        clrf 0x10, BANKED
        movlw 0x00
        movwf TRISB, ACCESS
        bsf INTCON, GIE, ACCESS
        bcf INTCON2, RBPU, ACCESS
        bsf T0CON, TMR0ON, ACCESS
        lfsr 0, 0x200
        movff PORTB, 0x120
        movlb 2
        movwf 0x05, BANKED
        cpfseq 0x05, BANKED
        goto far_target
        nop
        btfss STATUS, Z, ACCESS
        bra main
        tstfsz 0x06, BANKED
        incf 0x06, F, BANKED
        clrf BSR, ACCESS
        movwf 0x07, BANKED
        call compute
        movlb 3
        decfsz 0x08, F, BANKED
        bra main
        bra main

compute:
        rlncf WREG, W, ACCESS
        addwf PCL, F, ACCESS
        bra c0
        bra c1
        bra c2
c0:
        movlw 1
        return
c1:
        movlw 2
        return
c2:
        movlw 3
        return

far_target:
        setf 0x09, BANKED
        bra main

high_isr:
        bcf INTCON, TMR0IF, ACCESS
        retfie FAST

low_isr:
        bsf PIR1, TMR1IF, ACCESS
        btg RCON, IPEN, ACCESS
        retfie
        end
