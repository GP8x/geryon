; DOS COM program: 16-bit real mode, loaded at 0100h, no header.
        org 0x100
start:  mov dx, msg
        mov ah, 0x09
        int 0x21            ; print '$'-terminated string
        mov cx, 5
.loop:  call beep
        loop .loop
        mov ax, 0x4c00
        int 0x21            ; exit
beep:   mov dl, 7
        mov ah, 0x02
        int 0x21
        ret
msg:    db "Hello from a COM file", 13, 10, "$"
