section .text
global parse_ethernet
global parse_ipv4
global parse_tcp
global parse_udp
global extract_http_url
global extract_dns_query
global extract_payload_strings
global compute_packet_checksum

; ==============================================================================
; int parse_ethernet(const uint8_t* frame, size_t len, eth_header_t* out)
;
; Arguments (SysV ABI):
;   rdi = frame (const uint8_t*)
;   rsi = len (size_t)
;   rdx = out (eth_header_t*)
;
; Returns: payload offset (14 or 18 if VLAN) or -1 on error
; ==============================================================================
parse_ethernet:
    ; Bounds check: standard ethernet header is 14 bytes
    cmp rsi, 14
    jb .error

    ; Extract EtherType (bytes 12-13 of frame, big-endian)
    movzx eax, byte [rdi + 12]
    shl eax, 8
    movzx ecx, byte [rdi + 13]
    or eax, ecx

    mov r8d, 14 ; default payload offset

    ; Check if VLAN tagged (EtherType == 0x8100)
    cmp eax, 0x8100
    jne .store_eth

    ; For VLAN, check if we have at least 18 bytes
    cmp rsi, 18
    jb .error

    ; Extract inner EtherType (bytes 16-17 of frame)
    movzx eax, byte [rdi + 16]
    shl eax, 8
    movzx ecx, byte [rdi + 17]
    or eax, ecx

    mov r8d, 18 ; payload offset is 18 for VLAN

.store_eth:
    ; Store in eth_header_t:
    ; offset 0:  src_mac (6 bytes) <- copy from frame+6
    ; offset 6:  dst_mac (6 bytes) <- copy from frame+0
    ; offset 12: ethertype (2 bytes)
    ; offset 16: payload_offset (4 bytes)

    ; Copy src_mac (bytes 6-11 of frame) -> out->src_mac (offset 0)
    mov r9, [rdi + 6]       ; load 8 bytes starting from byte 6
    mov [rdx], r9           ; copy first 6 bytes (overwriting past src_mac is fine since we overwrite dst_mac next)

    ; Copy dst_mac (bytes 0-5 of frame) -> out->dst_mac (offset 6)
    mov r9, [rdi]           ; load first 8 bytes
    mov [rdx + 6], r9       ; write to offset 6. This aligns dst_mac, and we overwrite ethertype next

    ; Store EtherType (host byte order)
    mov [rdx + 12], ax

    ; Store payload_offset
    mov [rdx + 16], r8d

    mov eax, r8d            ; return payload offset
    ret

.error:
    mov eax, -1
    ret


; ==============================================================================
; int parse_ipv4(const uint8_t* ip_start, size_t len, ip_header_t* out)
;
; Arguments:
;   rdi = ip_start (const uint8_t*)
;   rsi = len (size_t)
;   rdx = out (ip_header_t*)
;
; Returns: header length (IHL * 4) or -1 on error
; ==============================================================================
parse_ipv4:
    ; Check minimum IPv4 header length
    cmp rsi, 20
    jb .error

    ; Verify Version == 4 (upper 4 bits of byte 0)
    mov al, [rdi]
    shr al, 4
    cmp al, 4
    jne .error

    ; Extract IHL (lower 4 bits of byte 0)
    mov al, [rdi]
    and al, 0x0F
    movzx ecx, al
    shl ecx, 2              ; ecx = IHL * 4 (header length)

    ; Bounds check against len
    movzx r8, cx
    cmp rsi, r8
    jb .error

    ; Check IHL >= 5 (20 bytes)
    cmp cx, 20
    jb .error

    ; Store in ip_header_t:
    ; offset 0:  src_ip (4 bytes)
    ; offset 4:  dst_ip (4 bytes)
    ; offset 8:  protocol (1 byte)
    ; offset 10: total_len (2 bytes)
    ; offset 12: header_len (4 bytes)

    ; Copy src_ip (bytes 12-15 of ip_start)
    mov r9d, [rdi + 12]
    mov [rdx], r9d

    ; Copy dst_ip (bytes 16-19 of ip_start)
    mov r9d, [rdi + 16]
    mov [rdx + 4], r9d

    ; Copy protocol (byte 9)
    mov r9b, [rdi + 9]
    mov [rdx + 8], r9b

    ; Copy total_len (bytes 2-3, convert from big endian to host order)
    movzx r9d, byte [rdi + 2]
    shl r9d, 8
    movzx r10d, byte [rdi + 3]
    or r9d, r10d
    mov [rdx + 10], r9w

    ; Store header_len
    mov [rdx + 12], ecx

    mov eax, ecx            ; return header length
    ret

.error:
    mov eax, -1
    ret


; ==============================================================================
; int parse_tcp(const uint8_t* tcp_start, size_t len, tcp_header_t* out)
;
; Arguments:
;   rdi = tcp_start (const uint8_t*)
;   rsi = len (size_t)
;   rdx = out (tcp_header_t*)
;
; Returns: header length (Data Offset * 4) or -1 on error
; ==============================================================================
parse_tcp:
    ; Check minimum TCP header length
    cmp rsi, 20
    jb .error

    ; Extract Data Offset (upper 4 bits of byte 12)
    mov al, [rdi + 12]
    shr al, 4
    movzx ecx, al
    shl ecx, 2              ; ecx = Data Offset * 4

    ; Bounds check against len
    movzx r8, cx
    cmp rsi, r8
    jb .error

    ; Check data offset >= 5 (20 bytes)
    cmp cx, 20
    jb .error

    ; Store in tcp_header_t:
    ; offset 0:  src_port (2 bytes)
    ; offset 2:  dst_port (2 bytes)
    ; offset 4:  flags (1 byte)
    ; offset 8:  header_len (4 bytes)
    ; offset 12: option_len (4 bytes)

    ; Src port (bytes 0-1, big-endian)
    movzx r9d, byte [rdi]
    shl r9d, 8
    movzx r10d, byte [rdi + 1]
    or r9d, r10d
    mov [rdx], r9w

    ; Dst port (bytes 2-3, big-endian)
    movzx r9d, byte [rdi + 2]
    shl r9d, 8
    movzx r10d, byte [rdi + 3]
    or r9d, r10d
    mov [rdx + 2], r9w

    ; Flags (byte 13)
    mov r9b, [rdi + 13]
    mov [rdx + 4], r9b

    ; Header length
    mov [rdx + 8], ecx

    ; Option length = header_len - 20
    sub ecx, 20
    mov [rdx + 12], ecx

    add ecx, 20             ; restore header_len
    mov eax, ecx
    ret

.error:
    mov eax, -1
    ret


; ==============================================================================
; int parse_udp(const uint8_t* udp_start, size_t len, udp_header_t* out)
;
; Arguments:
;   rdi = udp_start (const uint8_t*)
;   rsi = len (size_t)
;   rdx = out (udp_header_t*)
;
; Returns: 8 or -1 on error
; ==============================================================================
parse_udp:
    ; Check minimum UDP header length
    cmp rsi, 8
    jb .error

    ; Store in udp_header_t:
    ; offset 0: src_port (2 bytes)
    ; offset 2: dst_port (2 bytes)
    ; offset 4: length (2 bytes)

    ; Src port (bytes 0-1, big-endian)
    movzx r9d, byte [rdi]
    shl r9d, 8
    movzx r10d, byte [rdi + 1]
    or r9d, r10d
    mov [rdx], r9w

    ; Dst port (bytes 2-3, big-endian)
    movzx r9d, byte [rdi + 2]
    shl r9d, 8
    movzx r10d, byte [rdi + 3]
    or r9d, r10d
    mov [rdx + 2], r9w

    ; Length (bytes 4-5, big-endian)
    movzx r9d, byte [rdi + 4]
    shl r9d, 8
    movzx r10d, byte [rdi + 5]
    or r9d, r10d
    mov [rdx + 4], r9w

    mov eax, 8
    ret

.error:
    mov eax, -1
    ret


; ==============================================================================
; int extract_http_url(const uint8_t* payload, size_t len, char* url_buf, size_t buf_len)
;
; Arguments:
;   rdi = payload (const uint8_t*)
;   rsi = len (size_t)
;   rdx = url_buf (char*)
;   rcx = buf_len (size_t)
;
; Returns: URL length or -1 on error / not HTTP
; ==============================================================================
extract_http_url:
    push rbx
    push r12
    push r13
    push r14
    push r15

    ; Keep registers
    mov r12, rdi            ; payload
    mov r13, rsi            ; len
    mov r14, rdx            ; url_buf
    mov r15, rcx            ; buf_len

    ; Ensure output buffer has room
    cmp r15, 8
    jbe .not_found_pop

    ; Let's check for HTTP method at the beginning of payload
    ; Supports: "GET ", "POST ", "PUT ", "DELETE ", "HEAD "
    ; We check GET first (4 bytes)
    cmp r13, 5
    jb .not_found_pop

    ; GET 
    mov eax, [r12]
    and eax, 0xFFFFFF00     ; Mask first 3 bytes (GET) and space? Wait, "GET " is 4 bytes.
    ; "GET " in hex: 'G'=0x47, 'E'=0x45, 'T'=0x54, ' '=0x20
    ; Little endian: 0x20544547
    cmp eax, 0x20544547
    je .found_get

    ; POST
    ; "POST " in hex: 'P'=0x50, 'O'=0x4F, 'S'=0x53, 'T'=0x54, ' '=0x20
    ; Let's check 4 bytes: 0x54534F50 ("POST")
    mov eax, [r12]
    cmp eax, 0x54534F50
    jne .check_put
    cmp byte [r12 + 4], 0x20 ; space
    je .found_post

.check_put:
    ; PUT
    ; "PUT " in hex: 'P'=0x50, 'U'=0x55, 'T'=0x54, ' '=0x20
    ; Little endian 4 bytes: 0x20545550
    mov eax, [r12]
    and eax, 0xFFFFFF00
    cmp eax, 0x20545550
    je .found_put

    ; HEAD
    ; "HEAD " in hex: 'H'=0x48, 'E'=0x45, 'A'=0x41, 'D'=0x44, ' '=0x20
    ; Little endian 4 bytes: 0x44414548
    mov eax, [r12]
    cmp eax, 0x44414548
    jne .check_delete
    cmp byte [r12 + 4], 0x20
    je .found_head

.check_delete:
    ; DELETE
    ; "DELETE " in hex: 'D'=0x44, 'E'=0x45, 'L'=0x4C, 'E'=0x45, 'T'=0x54, 'E'=0x45, ' '=0x20
    cmp r13, 8
    jb .not_found_pop
    mov eax, [r12]
    cmp eax, 0x45544544     ; "DELE"
    jne .not_found_pop
    movzx eax, word [r12 + 4]
    cmp ax, 0x4554          ; "TE"
    jne .not_found_pop
    cmp byte [r12 + 6], 0x20 ; " "
    je .found_delete

    jmp .not_found_pop

.found_get:
    mov r8d, 4              ; method offset
    jmp .parse_uri
.found_put:
    mov r8d, 4
    jmp .parse_uri
.found_post:
    mov r8d, 5
    jmp .parse_uri
.found_head:
    mov r8d, 5
    jmp .parse_uri
.found_delete:
    mov r8d, 7

.parse_uri:
    ; URI starts at payload + r8d
    mov ebx, r8d            ; rbx = URI offset (32-bit mov zero-extends to 64-bit)
    mov r9, rbx             ; r9 will track the end of URI

.uri_loop:
    cmp r9, r13             ; out of bounds?
    jae .uri_done
    mov al, [r12 + r9]
    cmp al, 0x20            ; space
    je .uri_done
    cmp al, 0x0D            ; \r
    je .uri_done
    cmp al, 0x0A            ; \n
    je .uri_done
    inc r9
    jmp .uri_loop

.uri_done:
    ; URI length is r9 - rbx
    mov r10, r9
    sub r10, rbx            ; r10 = uri_len

    ; Now scan remaining payload for case-insensitive "Host: "
    ; We check starting from r9 up to r13 - 6
    mov r11, r9

.host_scan_loop:
    mov r8, r13
    sub r8, 6
    cmp r11, r8
    jae .host_not_found

    ; Case-insensitive check for "host:" or "Host:"
    mov al, [r12 + r11]
    or al, 0x20             ; lower
    cmp al, 'h'
    jne .next_host_char

    mov al, [r12 + r11 + 1]
    or al, 0x20
    cmp al, 'o'
    jne .next_host_char

    mov al, [r12 + r11 + 2]
    or al, 0x20
    cmp al, 's'
    jne .next_host_char

    mov al, [r12 + r11 + 3]
    or al, 0x20
    cmp al, 't'
    jne .next_host_char

    cmp byte [r12 + r11 + 4], ':'
    je .found_host_prefix

.next_host_char:
    inc r11
    jmp .host_scan_loop

.found_host_prefix:
    ; Host value starts at r11 + 5, skip whitespace
    add r11, 5

.skip_host_ws:
    cmp r11, r13
    jae .host_not_found
    mov al, [r12 + r11]
    cmp al, 0x20            ; space
    je .inc_host_ws
    cmp al, 0x09            ; tab
    je .inc_host_ws
    jmp .host_value_start

.inc_host_ws:
    inc r11
    jmp .skip_host_ws

.host_value_start:
    mov rdx, r11            ; rdx = host value offset

.host_value_loop:
    cmp r11, r13
    jae .host_value_done
    mov al, [r12 + r11]
    cmp al, 0x0D            ; \r
    je .host_value_done
    cmp al, 0x0A            ; \n
    je .host_value_done
    cmp al, 0x20            ; space
    je .host_value_done
    inc r11
    jmp .host_value_loop

.host_value_done:
    mov r8, r11
    sub r8, rdx             ; r8 = host length
    jmp .assemble_url

.host_not_found:
    ; If no host found, we just write the URI or empty host
    xor r8, r8              ; host_len = 0

.assemble_url:
    ; Host is at payload + rdx, len r8
    ; URI is at payload + rbx, len r10
    ; We write Host, then URI to url_buf
    ; Output limit is r15 (buf_len)

    xor eax, eax            ; bytes written to url_buf
    cmp r8, 0
    je .write_uri

    ; Copy Host
    xor edi, edi            ; index in host

.copy_host_loop:
    cmp rdi, r8
    jae .host_copied
    mov r11, rax
    inc r11
    cmp r11, r15            ; bounds check
    jae .truncate_done

    lea r11, [rdx + rdi]
    mov cl, [r12 + r11]
    mov [r14 + rax], cl
    inc rax
    inc rdi
    jmp .copy_host_loop

.host_copied:
.write_uri:
    ; Copy URI
    xor edi, edi

.copy_uri_loop:
    cmp rdi, r10
    jae .uri_copied
    mov r11, rax
    inc r11
    cmp r11, r15            ; bounds check
    jae .truncate_done

    lea r11, [rbx + rdi]
    mov cl, [r12 + r11]
    mov [r14 + rax], cl
    inc rax
    inc rdi
    jmp .copy_uri_loop

.uri_copied:
.truncate_done:
    ; Null-terminate
    mov byte [r14 + rax], 0
    jmp .success

.not_found_pop:
    mov eax, -1
.success:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret


; ==============================================================================
; int extract_dns_query(const uint8_t* payload, size_t len, char* domain_buf, size_t buf_len)
;
; Arguments:
;   rdi = payload (const uint8_t*)
;   rsi = len (size_t)
;   rdx = domain_buf (char*)
;   rcx = buf_len (size_t)
;
; Returns: 0 on success, -1 on error
; ==============================================================================
extract_dns_query:
    push rbx
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi            ; payload
    mov r13, rsi            ; len
    mov r14, rdx            ; domain_buf
    mov r15, rcx            ; buf_len

    ; Standard DNS Header is 12 bytes
    cmp r13, 12
    jb .dns_error

    ; Extract QDCOUNT (bytes 4-5, big-endian)
    movzx eax, byte [r12 + 4]
    shl eax, 8
    movzx ecx, byte [r12 + 5]
    or eax, ecx
    cmp eax, 0              ; Must have at least 1 question
    je .dns_error

    ; Start of Question Section
    mov r8, 12              ; current offset in payload
    xor r9, r9              ; written offset in domain_buf
    xor r10, r10            ; compression jump recursion depth count (max 5 jumps)

.parse_labels:
    cmp r8, r13             ; payload bounds check
    jae .dns_error

    movzx eax, byte [r12 + r8] ; read label length

    ; Check if 0 (end of domain name)
    cmp al, 0
    je .label_finished

    ; Check compression pointer (upper two bits set: 0xC0)
    mov ecx, eax
    and ecx, 0xC0
    cmp ecx, 0xC0
    je .compression_ptr

    ; Normal label
    inc r8                  ; skip length byte
    movzx ebx, al           ; ebx = label len
    
    ; Bounds check
    mov r11, r8
    add r11, rbx
    cmp r11, r13
    jae .dns_error

    ; Append dot if not first label
    cmp r9, 0
    je .copy_label_chars

    ; Check domain buffer bounds
    mov r11, r9
    add r11, 2
    cmp r11, r15
    jae .dns_error
    mov byte [r14 + r9], '.'
    inc r9

.copy_label_chars:
    xor ecx, ecx

.copy_loop:
    cmp ecx, ebx
    jae .label_copied
    mov r11, r9
    add r11, 2
    cmp r11, r15            ; bounds check
    jae .dns_error

    lea r11, [r8 + rcx]
    mov dl, [r12 + r11]
    mov [r14 + r9], dl
    inc r9
    inc rcx
    jmp .copy_loop

.label_copied:
    add r8, rbx             ; advance payload offset
    jmp .parse_labels

.compression_ptr:
    ; Increment compression recursion depth
    inc r10
    cmp r10, 5
    jg .dns_error           ; recursive loop protection

    ; Compression offset: lower 6 bits of first byte + second byte
    movzx ecx, byte [r12 + r8]
    and ecx, 0x3F
    shl ecx, 8
    
    ; Check if next byte exists
    mov r11, r8
    inc r11
    cmp r11, r13
    jae .dns_error

    movzx edx, byte [r12 + r8 + 1]
    or ecx, edx             ; ecx = jump offset

    ; Bounds check jump offset
    movzx r11, cx
    cmp r11, r13
    jae .dns_error

    ; If we jump, the next label parser continues at the jump target.
    ; But wait! Standard DNS compression requires us to ONLY skip 2 bytes in the main parsing flow.
    ; So, we capture where the NEXT field in the DNS question would be, which is r8 + 2.
    ; Let's save the current non-jump offset (r8 + 2) and follow the pointer.
    ; Wait, to keep assembly simple and memory-clean, once we jump, the remaining labels are resolved.
    ; However, standard queries end after the compression pointer.
    ; Let's just set r8 = jump_offset, and since compression pointers always resolve the REST of the domain name, we don't need to return to the original flow for the domain name itself!
    ; (But we would need to return to parse the QTYPE/QCLASS at the end. Since this function ONLY extracts the domain name, we can just resolve the domain name and exit!)
    movzx r8, cx
    jmp .parse_labels

.label_finished:
    ; Null-terminate domain_buf
    mov byte [r14 + r9], 0
    mov eax, 0
    jmp .dns_exit

.dns_error:
    mov eax, -1
.dns_exit:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret


; ==============================================================================
; int extract_payload_strings(const uint8_t* payload, size_t len, char* out_buf, size_t buf_len)
;
; Arguments:
;   rdi = payload (const uint8_t*)
;   rsi = len (size_t)
;   rdx = out_buf (char*)
;   rcx = buf_len (size_t)
;
; Returns: 0 on success, -1 on error
; ==============================================================================
extract_payload_strings:
    push rbx
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi            ; payload
    mov r13, rsi            ; len
    mov r14, rdx            ; out_buf
    mov r15, rcx            ; buf_len

    xor r9, r9              ; out_buf current index
    mov byte [r14 + r9], 0  ; initialize empty output string

    xor r8, r8              ; payload current index
    xor rbx, rbx            ; current consecutive printable count

.scan_loop:
    cmp r8, r13
    jae .flush_sequence

    mov al, [r12 + r8]

    ; Check if printable (0x20 <= al <= 0x7E)
    cmp al, 0x20
    jb .non_printable
    cmp al, 0x7E
    ja .non_printable

    ; Printable character!
    inc rbx                 ; increment count
    inc r8
    jmp .scan_loop

.non_printable:
    ; We hit a non-printable character. Check if we just completed a sequence of length >= 6
    cmp rbx, 6
    jge .copy_sequence

.reset_sequence:
    xor rbx, rbx            ; reset count
    inc r8
    jmp .scan_loop

.copy_sequence:
    ; We have a printable sequence ending at r8, of length rbx.
    ; Start of sequence is: r8 - rbx.
    mov r10, r8
    sub r10, rbx            ; r10 = start index in payload

    ; If out_buf is not empty, insert '|' delimiter
    cmp r9, 0
    je .do_copy

    mov r11, r9
    add r11, 2              ; space for '|' and null-term
    cmp r11, r15
    jae .out_buf_full
    mov byte [r14 + r9], '|'
    inc r9

.do_copy:
    xor ecx, ecx

.copy_char_loop:
    cmp ecx, ebx
    jae .sequence_copied
    mov r11, r9
    add r11, 2
    cmp r11, r15
    jae .out_buf_full

    lea r11, [r10 + rcx]
    mov dl, [r12 + r11]
    mov [r14 + r9], dl
    inc r9
    inc rcx
    jmp .copy_char_loop

.sequence_copied:
    jmp .reset_sequence

.flush_sequence:
    ; End of payload. Flush final sequence if >= 6
    cmp rbx, 6
    jl .out_buf_done

    mov r10, r13
    sub r10, rbx            ; start index

    cmp r9, 0
    je .do_flush_copy

    mov r11, r9
    add r11, 2
    cmp r11, r15
    jae .out_buf_full
    mov byte [r14 + r9], '|'
    inc r9

.do_flush_copy:
    xor ecx, ecx

.flush_copy_loop:
    cmp ecx, ebx
    jae .out_buf_done
    mov r11, r9
    add r11, 2
    cmp r11, r15
    jae .out_buf_full

    lea r11, [r10 + rcx]
    mov dl, [r12 + r11]
    mov [r14 + r9], dl
    inc r9
    inc rcx
    jmp .flush_copy_loop

.out_buf_full:
.out_buf_done:
    ; Ensure output is properly null-terminated
    cmp r15, 0
    je .success_exit
    mov byte [r14 + r9], 0

.success_exit:
    xor eax, eax
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret


; ==============================================================================
; uint16_t compute_packet_checksum(const uint8_t* data, size_t len)
;
; Arguments:
;   rdi = data (const uint8_t*)
;   rsi = len (size_t)
;
; Returns: 16-bit Internet Checksum
; ==============================================================================
compute_packet_checksum:
    xor eax, eax            ; eax = checksum accumulator (32-bit)
    mov rcx, rsi            ; rcx = len
    shr rcx, 1              ; number of 16-bit words (len / 2)
    xor r8, r8              ; index offset

    cmp rcx, 0
    je .check_odd

.sum_loop:
    movzx r9d, word [rdi + r8]
    add eax, r9d
    add r8, 2
    dec rcx
    jnz .sum_loop

.check_odd:
    test rsi, 1             ; Is len odd?
    jz .fold_checksum

    ; Add final byte padded with 0
    movzx r9d, byte [rdi + r8]
    add eax, r9d            ; equivalent to padding byte on the right? Wait!
    ; In RFC 1071, an odd byte is treated as the high byte of a 16-bit word, so the low byte is 0.
    ; Thus, it is byte << 8. Let's fix that!
    ; Yes, (byte << 8) is the correct 16-bit word addition for an odd byte.
    ; Let's write that:
    ; movzx r9d, byte [rdi + r8]
    ; shl r9d, 8
    ; add eax, r9d
    movzx r9d, byte [rdi + r8]
    shl r9d, 8
    add eax, r9d

.fold_checksum:
    ; Fold 32-bit sum into 16-bits
    ; while (sum >> 16) { sum = (sum & 0xffff) + (sum >> 16); }
.fold_loop:
    mov edx, eax
    shr edx, 16
    jz .fold_done
    and eax, 0xFFFF
    add eax, edx
    jmp .fold_loop

.fold_done:
    not ax                  ; Take one's complement
    and eax, 0xFFFF         ; mask to 16 bits
    ret

; ==============================================================================
; Capture Module Implementation in Assembly (COAL Project)
; ==============================================================================

global on_packet
global capture_thread_func
global stop_capture

; --- External C Globals ---
extern g_shutdown
extern g_handle
extern g_datalink
extern g_raw_packet_count
extern g_non_data_count
extern g_protected_count
extern g_llc_snap_fail
extern g_not_ipv4
extern g_parse_ipv4_fail
extern g_packets
extern g_packet_count
extern g_packets_mutex
extern g_verbose
extern g_interface
extern g_pmk_valid

; --- External C/Library Functions ---
extern pcap_breakloop
extern pcap_create
extern pcap_set_snaplen
extern pcap_set_promisc
extern pcap_set_timeout
extern pcap_activate
extern pcap_geterr
extern pcap_datalink
extern pcap_datalink_val_to_name
extern pcap_loop
extern pcap_close
extern pcap_set_rfmon
extern log_crit
extern log_info
extern log_warn
extern pthread_mutex_lock
extern pthread_mutex_unlock
extern print_packet
extern packet_handler
extern track_80211_frame_macs
extern wpa2_process_eapol
extern wpa2_try_decrypt_frame

section .bss
wpa2_plain_buf: resb 2048
wpa2_ip_len:    resq 1

section .text

; ==============================================================================
; void stop_capture(void)
; ==============================================================================
stop_capture:
    mov rdi, [rel g_handle]
    test rdi, rdi
    jz .no_handle
    jmp pcap_breakloop
.no_handle:
    ret

; ==============================================================================
; void on_packet(u_char* user, const struct pcap_pkthdr* hdr, const u_char* data)
;
; Arguments (SysV ABI):
;   rdi = user (u_char*)
;   rsi = hdr (const struct pcap_pkthdr*)
;   rdx = data (const u_char*)
; ==============================================================================
on_packet:
    push rbx
    push r12
    push r13
    push r14
    push r15

    ; Allocate 1840 bytes on stack for local parsed_packet_t
    sub rsp, 1840
    mov r15, rsp

    ; Save inputs
    mov r12, rsi ; r12 = hdr
    mov r13, rdx ; r13 = data

    ; Check shutdown
    mov eax, [rel g_shutdown]
    test eax, eax
    jz .not_shutdown
    mov rdi, [rel g_handle]
    call pcap_breakloop
    jmp .exit

.not_shutdown:
    inc qword [rel g_raw_packet_count]

    ; len = hdr->caplen (offset 16)
    mov r14d, dword [r12 + 16]

    ; Zero-initialize local parsed_packet_t
    mov rdi, r15
    xor eax, eax
    mov ecx, 230 ; 1840 / 8
    rep stosq

    ; Check datalink
    mov eax, [rel g_datalink]
    cmp eax, 1 ; DLT_EN10MB
    je .datalink_ethernet
    cmp eax, 127 ; DLT_IEEE802_11_RADIO
    je .datalink_radiotap
    cmp eax, 105 ; DLT_IEEE802_11
    je .datalink_80211
    jmp .exit

.datalink_ethernet:
    sub rsp, 32 ; Allocate temporary space for eth_header_t
    mov rdi, r13
    mov rsi, r14
    mov rdx, rsp
    call parse_ethernet
    cmp eax, 0
    jl .eth_fail

    movzx ecx, word [rsp + 12] ; ethertype
    cmp ecx, 0x0800 ; ETHERTYPE_IPV4
    je .eth_ok
    inc qword [rel g_not_ipv4]
.eth_fail:
    add rsp, 32
    jmp .exit

.eth_ok:
    ; Copy MAC addresses (12 bytes) from eth_header_t to parsed_packet_t
    mov r9, [rsp]
    mov [r15 + 1824], r9
    mov r9d, [rsp + 8]
    mov [r15 + 1832], r9d

    mov ebx, dword [rsp + 16] ; rbx = ip_offset
    add rsp, 32
    jmp .parse_ipv4

.datalink_radiotap:
    cmp r14, 4
    jb .exit
    movzx eax, byte [r13 + 2]
    movzx ecx, byte [r13 + 3]
    shl ecx, 8
    or eax, ecx ; eax = radiotap_len

    cmp r14, rax
    jbe .exit

    mov rsi, r14
    sub rsi, rax ; rsi = wlan_len
    cmp rsi, 24
    jb .exit

    lea rdi, [r13 + rax] ; rdi = wlan_data

    movzx ecx, byte [rdi]
    movzx edx, byte [rdi + 1]
    shl edx, 8
    or ecx, edx ; ecx = fc

    mov edx, ecx
    shr edx, 2
    and edx, 0x03 ; type
    cmp edx, 2
    je .radiotap_type_ok
    inc qword [rel g_non_data_count]
    call track_80211_frame_macs  ; rdi = wlan_data, track addr1/addr2
    jmp .exit

.radiotap_type_ok:
    ; Copy MAC addresses from 802.11 header (rdi) to parsed_packet_t (r15)
    mov r8, [rdi + 10]
    mov [r15 + 1824], r8
    mov r8, [rdi + 4]
    mov [r15 + 1830], r8

    test ecx, 0x4000 ; Protected?
    jz .radiotap_not_protected
    ; ── Protected frame: attempt WPA2 decryption ──────────────
    inc qword [rel g_protected_count]
    ; wpa2_try_decrypt_frame(raw_frame, frame_len, mac_hdr_offset,
    ;                        out_buf, out_ip_len*)
    ; mac_hdr_offset = radiotap_len (in rax), mac_hdr inside wlan_data
    ; We need the mac_hdr_offset from the start of r13 to the 802.11 hdr
    ; = radiotap_len (rax at this point is already used for radiotap_len)
    ; r13=data, r14=len; save rax (radiotap_len) in r9 first
    mov  eax, [rel g_pmk_valid]
    test eax, eax
    jz   .radiotap_protected_track  ; no key → track MACs then exit
    ; Recompute radiotap_len (lost rax, but we have wlan_data in rdi)
    ; We're inside .datalink_radiotap: rdi=wlan_data, rsi=wlan_len
    ; radiotap_len = rdi - r13
    mov  rax, rdi
    sub  rax, r13              ; rax = mac_hdr_offset (= radiotap_len)
    mov  rdi, r13              ; arg1: raw_frame
    mov  rsi, r14              ; arg2: frame_len
    mov  rdx, rax              ; arg3: mac_hdr_offset
    lea  rcx, [rel wpa2_plain_buf] ; arg4: out_buf
    lea  r8,  [rel wpa2_ip_len]    ; arg5: out_ip_len*
    call wpa2_try_decrypt_frame
    cmp  eax, 8
    jb   .exit
    cmp  byte [rel wpa2_plain_buf], 0xAA
    jne  .exit
    cmp  byte [rel wpa2_plain_buf + 1], 0xAA
    jne  .exit
    cmp  byte [rel wpa2_plain_buf + 2], 0x03
    jne  .exit
    movzx ecx, byte [rel wpa2_plain_buf + 6]
    shl   ecx, 8
    movzx edx, byte [rel wpa2_plain_buf + 7]
    or    ecx, edx
    cmp   ecx, 0x0800
    jne   .exit
    mov  r14d, eax
    lea  r13,  [rel wpa2_plain_buf]
    mov  rbx, 8
    jmp  .parse_ipv4

.radiotap_not_protected:
    mov edx, ecx
    shr edx, 4
    and edx, 0x0F ; subtype

    mov r8d, 24 ; mac_header_len
    mov r9d, ecx
    shr r9d, 8
    and r9d, 0x03
    cmp r9d, 0x03
    jne .radiotap_no_addr4
    add r8d, 6

.radiotap_no_addr4:
    test edx, 0x08
    jz .radiotap_no_qos
    add r8d, 2

.radiotap_no_qos:
    test ecx, 0x8000
    jz .radiotap_no_htc
    add r8d, 4

.radiotap_no_htc:
    mov r10, r8
    add r10, 8
    cmp rsi, r10
    jbe .radiotap_llc_fail

    lea r11, [rdi + r8] ; llc
    cmp byte [r11], 0xAA
    jne .radiotap_llc_fail
    cmp byte [r11 + 1], 0xAA
    jne .radiotap_llc_fail
    cmp byte [r11 + 2], 0x03
    je .radiotap_llc_ok

.radiotap_llc_fail:
    inc qword [rel g_llc_snap_fail]
    jmp .exit

.radiotap_llc_ok:
    movzx edx, byte [r11 + 6]
    shl edx, 8
    movzx r9d, byte [r11 + 7]
    or edx, r9d
    cmp edx, 0x0800
    je .radiotap_ipv4_ok
    ; Check EAPOL (0x888E)
    cmp edx, 0x888E
    jne .radiotap_not_ipv4
    ; ── EAPOL frame: feed to WPA2 handshake tracker ──────────
    ; wpa2_process_eapol(frame, frame_len, mac_hdr_offset, llc_offset)
    ; mac_hdr_offset = distance from r13 to wlan_data
    mov  rax, rdi          ; rdi=wlan_data
    sub  rax, r13          ; mac_hdr_offset
    mov  rbx, rax
    add  rbx, r8           ; llc_offset = mac_hdr_offset + mac_header_len
    mov  rdi, r13
    mov  rsi, r14
    mov  rdx, rax
    mov  rcx, rbx
    call wpa2_process_eapol
    jmp  .exit
.radiotap_not_ipv4:
    inc qword [rel g_not_ipv4]
    jmp .exit

.radiotap_ipv4_ok:
    mov rbx, rax
    add rbx, r8
    add rbx, 8 ; rbx = ip_offset
    jmp .parse_ipv4

.datalink_80211:
    cmp r14, 24
    jb .exit

    movzx ecx, byte [r13]
    movzx edx, byte [r13 + 1]
    shl edx, 8
    or ecx, edx ; ecx = fc

    mov edx, ecx
    shr edx, 2
    and edx, 0x03 ; type
    cmp edx, 2
    je .80211_type_ok
    inc qword [rel g_non_data_count]
    ; rdi not available here (r13=data), use r13 directly
    mov rdi, r13
    call track_80211_frame_macs
    jmp .exit

.80211_type_ok:
    ; Copy MAC addresses from 802.11 header (r13) to parsed_packet_t (r15)
    mov r8, [r13 + 10]
    mov [r15 + 1824], r8
    mov r8, [r13 + 4]
    mov [r15 + 1830], r8

    test ecx, 0x4000
    jz .80211_not_protected
    ; ── Protected frame: attempt WPA2 decryption ──────────────
    inc qword [rel g_protected_count]
    mov  eax, [rel g_pmk_valid]
    test eax, eax
    jz   .raw80211_protected_track  ; no key → track MACs then exit
    ; mac_hdr_offset = 0 (no radiotap for DLT_IEEE802_11)
    mov  rdi, r13
    mov  rsi, r14
    xor  rdx, rdx              ; mac_hdr_offset = 0
    lea  rcx, [rel wpa2_plain_buf]
    lea  r8,  [rel wpa2_ip_len]
    call wpa2_try_decrypt_frame
    cmp  eax, 8
    jb   .exit
    cmp  byte [rel wpa2_plain_buf], 0xAA
    jne  .exit
    cmp  byte [rel wpa2_plain_buf + 1], 0xAA
    jne  .exit
    cmp  byte [rel wpa2_plain_buf + 2], 0x03
    jne  .exit
    movzx ecx, byte [rel wpa2_plain_buf + 6]
    shl   ecx, 8
    movzx edx, byte [rel wpa2_plain_buf + 7]
    or    ecx, edx
    cmp   ecx, 0x0800
    jne   .exit
    mov  r14d, eax
    lea  r13,  [rel wpa2_plain_buf]
    mov  rbx, 8
    jmp  .parse_ipv4

.80211_not_protected:
    mov edx, ecx
    shr edx, 4
    and edx, 0x0F ; subtype

    mov r8d, 24 ; mac_header_len
    mov r9d, ecx
    shr r9d, 8
    and r9d, 0x03
    cmp r9d, 0x03
    jne .80211_no_addr4
    add r8d, 6

.80211_no_addr4:
    test edx, 0x08
    jz .80211_no_qos
    add r8d, 2

.80211_no_qos:
    test ecx, 0x8000
    jz .80211_no_htc
    add r8d, 4

.80211_no_htc:
    mov r10, r8
    add r10, 8
    cmp r14, r10
    jbe .80211_llc_fail

    lea r11, [r13 + r8] ; llc
    cmp byte [r11], 0xAA
    jne .80211_llc_fail
    cmp byte [r11 + 1], 0xAA
    jne .80211_llc_fail
    cmp byte [r11 + 2], 0x03
    je .80211_llc_ok

.80211_llc_fail:
    inc qword [rel g_llc_snap_fail]
    jmp .exit

.80211_llc_ok:
    movzx edx, byte [r11 + 6]
    shl edx, 8
    movzx r9d, byte [r11 + 7]
    or edx, r9d
    cmp edx, 0x0800
    je .80211_ipv4_ok
    ; Check EAPOL (0x888E)
    cmp edx, 0x888E
    jne .80211_not_ipv4
    ; ── EAPOL (DLT_IEEE802_11): pass to handshake tracker ────
    ; mac_hdr_offset=0, llc_offset=mac_header_len(r8)
    mov  rdi, r13
    mov  rsi, r14
    xor  rdx, rdx          ; mac_hdr_offset = 0
    mov  rcx, r8           ; llc_offset = mac_header_len
    call wpa2_process_eapol
    jmp  .exit
.80211_not_ipv4:
    inc qword [rel g_not_ipv4]
    jmp .exit

.80211_ipv4_ok:
    mov rbx, r8
    add rbx, 8 ; rbx = ip_offset
    jmp .parse_ipv4

.parse_ipv4:
    cmp r14, rbx
    jbe .exit

    sub rsp, 16 ; temporary space for ip_header_t
    lea rdi, [r13 + rbx]
    mov rsi, r14
    sub rsi, rbx
    mov rdx, rsp
    call parse_ipv4
    cmp eax, 0
    jl .ip_fail

    ; Fill parsed_packet_t
    mov r8, [r12] ; tv_sec
    mov [r15 + 1816], r8

    mov r9d, [r12 + 20] ; len
    mov [r15 + 1808], r9d

    mov r10d, [rsp] ; src_ip
    mov [r15 + 1792], r10d

    mov r10d, [rsp + 4] ; dst_ip
    mov [r15 + 1796], r10d

    mov r10b, [rsp + 8] ; protocol
    mov [r15 + 1804], r10b

    mov r11d, dword [rsp + 12] ; header_len
    add rbx, r11 ; rbx is now tp_off

    add rsp, 16
    cmp r14, rbx
    jbe .store_pkt

    movzx eax, byte [r15 + 1804]
    cmp eax, 6 ; PROTO_TCP
    je .parse_tcp
    cmp eax, 17 ; PROTO_UDP
    je .parse_udp
    jmp .store_pkt

.ip_fail:
    inc qword [rel g_parse_ipv4_fail]
    add rsp, 16
    jmp .exit

.parse_tcp:
    sub rsp, 16
    lea rdi, [r13 + rbx]
    mov rsi, r14
    sub rsi, rbx
    mov rdx, rsp
    call parse_tcp
    cmp eax, 0
    jl .tcp_fail

    movzx ecx, word [rsp]
    mov [r15 + 1800], cx
    movzx ecx, word [rsp + 2]
    mov [r15 + 1802], cx

    mov eax, dword [rsp + 8]
    add rax, rbx ; rax = payload_off

    add rsp, 16
    cmp r14, rax
    jbe .store_pkt

    lea rdi, [r13 + rax] ; payload
    mov rsi, r14
    sub rsi, rax ; plen
    lea rdx, [r15 + 0] ; url
    mov rcx, 512
    push rdi
    push rsi
    call extract_http_url
    pop rsi
    pop rdi

    lea rdx, [r15 + 768] ; payload_strings
    mov rcx, 1024
    call extract_payload_strings
    jmp .store_pkt

.tcp_fail:
    add rsp, 16
    jmp .store_pkt

.parse_udp:
    sub rsp, 16
    lea rdi, [r13 + rbx]
    mov rsi, r14
    sub rsi, rbx
    mov rdx, rsp
    call parse_udp
    cmp eax, 0
    jl .udp_fail

    movzx ecx, word [rsp]
    mov [r15 + 1800], cx
    movzx ecx, word [rsp + 2]
    mov [r15 + 1802], cx

    add rsp, 16
    lea rax, [rbx + 8] ; payload_off
    cmp r14, rax
    jbe .store_pkt

    lea rdi, [r13 + rax] ; payload
    mov rsi, r14
    sub rsi, rax ; plen

    movzx ecx, word [r15 + 1800]
    cmp ecx, 53
    je .dns_extract
    movzx ecx, word [r15 + 1802]
    cmp ecx, 53
    jne .dns_skip

.dns_extract:
    push rdi
    push rsi
    lea rdx, [r15 + 512] ; domain
    mov rcx, 256
    call extract_dns_query
    pop rsi
    pop rdi

.dns_skip:
    lea rdx, [r15 + 768] ; payload_strings
    mov rcx, 1024
    call extract_payload_strings
    jmp .store_pkt

.udp_fail:
    add rsp, 16
    jmp .store_pkt

.store_pkt:
    lea rdi, [rel g_packets_mutex]
    call pthread_mutex_lock

    mov eax, [rel g_packet_count]
    cmp eax, 65536
    jae .unlock_mutex

    imul rbx, rax, 1840
    lea rdi, [rel g_packets]
    add rdi, rbx

    mov rsi, r15
    mov rcx, 230
    rep movsq

    inc dword [rel g_packet_count]

.unlock_mutex:
    lea rdi, [rel g_packets_mutex]
    call pthread_mutex_unlock

    mov rdi, r15
    call packet_handler

; Protected data frame, no WPA2 key — still track the MACs we can see.
; rdi = wlan_data (radiotap path)
.radiotap_protected_track:
    call track_80211_frame_macs  ; rdi already = wlan_data
    jmp .exit

; Protected data frame (raw 802.11), no WPA2 key — track MACs from r13.
.raw80211_protected_track:
    mov rdi, r13
    call track_80211_frame_macs
    jmp .exit

.exit:
    add rsp, 1840
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ==============================================================================
; void* capture_thread_func(void* arg)
;
; Arguments (SysV ABI):
;   rdi = arg (void*)
; ==============================================================================
capture_thread_func:
    push rbp
    mov rbp, rsp
    sub rsp, 272 ; 256 bytes for errbuf + 16 bytes padding

    ; g_handle = pcap_create(g_interface, errbuf)
    lea rdi, [rel g_interface]
    lea rsi, [rbp - 256]
    call pcap_create
    mov [rel g_handle], rax
    test rax, rax
    jnz .pcap_created

    lea rdi, [rel .str_pcap_create_failed]
    lea rsi, [rbp - 256]
    xor al, al
    call log_crit
    xor eax, eax
    jmp .exit_thread

.pcap_created:
    mov rdi, [rel g_handle]
    mov esi, 65535
    call pcap_set_snaplen

    mov rdi, [rel g_handle]
    mov esi, 1
    call pcap_set_promisc

    mov rdi, [rel g_handle]
    mov esi, 500
    call pcap_set_timeout

    mov rdi, [rel g_handle]
    call pcap_activate
    ; pcap_activate: 0=ok, >0=warning (continue), <0=hard error
    test eax, eax
    jns .pcap_activated          ; >= 0: success or warning, both are OK

    mov rdi, [rel g_handle]
    call pcap_geterr
    mov rsi, rax
    lea rdi, [rel .str_pcap_activate_failed]
    xor al, al
    call log_crit

    mov rdi, [rel g_handle]
    call pcap_close
    mov qword [rel g_handle], 0
    xor eax, eax
    jmp .exit_thread

.pcap_activated:
    mov rdi, [rel g_handle]
    call pcap_datalink
    mov [rel g_datalink], eax

    mov edi, eax
    call pcap_datalink_val_to_name
    mov rdx, rax
    mov esi, [rel g_datalink]
    lea rdi, [rel .str_datalink_type]
    xor al, al
    call log_info

.capture_loop:
    mov eax, [rel g_shutdown]
    test eax, eax
    jnz .capture_loop_end

    mov rdi, [rel g_handle]
    mov rsi, -1
    lea rdx, [rel on_packet]
    xor ecx, ecx
    call pcap_loop
    cmp eax, -2
    je .capture_loop_end
    cmp eax, -1
    jne .capture_loop

    mov rdi, [rel g_handle]
    call pcap_geterr
    mov rsi, rax
    lea rdi, [rel .str_pcap_loop_error]
    xor al, al
    call log_warn

.capture_loop_end:
    lea rdi, [rel .str_stats_header]
    xor al, al
    call log_info

    lea rdi, [rel .str_stat_raw]
    mov rsi, [rel g_raw_packet_count]
    xor al, al
    call log_info

    lea rdi, [rel .str_stat_nondata]
    mov rsi, [rel g_non_data_count]
    xor al, al
    call log_info

    lea rdi, [rel .str_stat_protected]
    mov rsi, [rel g_protected_count]
    xor al, al
    call log_info

    lea rdi, [rel .str_stat_llc]
    mov rsi, [rel g_llc_snap_fail]
    xor al, al
    call log_info

    lea rdi, [rel .str_stat_notipv4]
    mov rsi, [rel g_not_ipv4]
    xor al, al
    call log_info

    lea rdi, [rel .str_stat_ipv4fail]
    mov rsi, [rel g_parse_ipv4_fail]
    xor al, al
    call log_info

    mov rdi, [rel g_handle]
    call pcap_close
    mov qword [rel g_handle], 0
    xor eax, eax

.exit_thread:
    mov rsp, rbp
    pop rbp
    ret

section .rodata
.str_pcap_create_failed:    db "pcap_create failed: %s", 0
.str_pcap_activate_failed:  db "pcap_activate failed: %s", 0
.str_datalink_type:         db "Datalink type: %d (%s)", 0
.str_pcap_loop_error:       db "pcap_loop error: %s", 0
.str_stats_header:          db "Capture debug stats:", 0
.str_stat_raw:              db "  Raw packets received : %lu", 0
.str_stat_nondata:          db "  Non-data (type != 2) : %lu", 0
.str_stat_protected:        db "  Protected (encrypted): %lu", 0
.str_stat_llc:              db "  LLC/SNAP parsing fail: %lu", 0
.str_stat_notipv4:          db "  Not IPv4             : %lu", 0
.str_stat_ipv4fail:         db "  IPv4 parsing fail    : %lu", 0
