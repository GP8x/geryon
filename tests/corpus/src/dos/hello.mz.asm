; DOS MZ executable, header written by hand: a 32-byte header, then one segment of
; code and data. DOS loads the image after the header at CS:0, so code-segment offsets are
; relative to the label `image`.
        bits 16
        org 0
header:
        db "MZ"
        dw (file_end - header) % 512          ; bytes in the last 512-byte page
        dw (file_end - header + 511) / 512    ; pages in the file
        dw 0                                  ; relocations
        dw (image - header) / 16              ; header size in paragraphs
        dw 0x0010                             ; minimum extra paragraphs
        dw 0xffff                             ; maximum extra paragraphs
        dw 0                                  ; initial SS, relative to the image
        dw 0x0100                             ; initial SP
        dw 0                                  ; checksum
        dw start - image                      ; initial IP
        dw 0                                  ; initial CS, relative to the image
        dw 0x1c                               ; relocation table offset
        dw 0                                  ; overlay number
        times 32 - ($ - header) db 0

image:
start:  mov ax, cs
        mov ds, ax
        mov dx, message - image
        mov ah, 0x09
        int 0x21                              ; print '$'-terminated string
        call count_down
        mov ax, 0x4c00
        int 0x21                              ; exit
count_down:
        mov cx, 3
.loop:  dec cx
        jnz .loop
        ret
message: db "Hello from an MZ file", 13, 10, "$"
file_end:
