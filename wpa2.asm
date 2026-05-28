; wpa2.asm ── WPA2 4-way handshake tracker + CCMP decryption dispatcher
;
; Exports (callable from C / parser.asm):
;   wpa2_find_or_create_session(mac1, mac2) -> rax (session* or NULL)
;   wpa2_process_eapol(frame, frame_len, mac_hdr_offset, llc_offset)
;   wpa2_try_decrypt_frame(raw_frame, frame_len, mac_hdr_offset,
;                          out_buf, out_ip_len*) -> rax (bytes written / -1)
;
; wpa2_session_t layout (184 bytes, matches sniffer.h):
;   [  0] ptk[64]
;   [ 64] tk[16]
;   [ 80] kck[16]
;   [ 96] client_mac[6]
;   [102] ap_mac[6]
;   [108] anonce[32]
;   [140] snonce[32]
;   [172] handshake_state  (int)
;   [176] ptk_valid        (int)
;   [180] _pad[4]
;
; EAPOL-Key Key Info bits (host order, after byte-swap from network):
;   bit 3  = Key Type (1=Pairwise)
;   bit 7  = Key ACK
;   bit 8  = Key MIC

bits 64

%define SESSION_SIZE      184
%define MAX_SESSIONS      32
%define OFF_PTK           0
%define OFF_TK            64
%define OFF_KCK           80
%define OFF_CLIENT_MAC    96
%define OFF_AP_MAC        102
%define OFF_ANONCE        108
%define OFF_SNONCE        140
%define OFF_HS_STATE      172
%define OFF_PTK_VALID     176

%define EAPOL_TYPE_KEY    3
%define EAPOL_DESC_RSN    2

global wpa2_find_or_create_session
global wpa2_process_eapol
global wpa2_try_decrypt_frame

extern g_pmk_valid
extern g_wpa2_sessions
extern g_wpa2_session_count
extern wpa2_derive_ptk_c
extern wpa2_decrypt_ccmp_c
extern log_info
extern log_warn
extern wpa2_debug_log_session
extern wpa2_debug_log_decrypt_fail
extern wpa2_debug_log_eapol
extern wpa2_log_got_anonce
extern wpa2_log_got_snonce
extern wpa2_log_decrypt_ok
extern wpa2_debug_dump_plaintext

section .rodata
str_table_full:   db "WPA2: Session table full", 0
str_dbg_found:    db "found", 0
str_dbg_created:  db "created", 0

section .text

; ============================================================================
; wpa2_session_t* wpa2_find_or_create_session(mac1, mac2)
;
; Searches g_wpa2_sessions for {ap_mac,client_mac} matching {mac1,mac2}
; in either order. Creates new entry if not found and table not full.
;
; rdi = mac1 (6 bytes)   rsi = mac2 (6 bytes)
; rax = session*  or 0 if table full
; ============================================================================
wpa2_find_or_create_session:
    push rbx
    push r12
    push r13

    mov  r12, rdi                   ; r12 = mac1
    mov  r13, rsi                   ; r13 = mac2

    xor  ebx, ebx                   ; ebx = loop index i
    mov  ecx, [rel g_wpa2_session_count]

.scan:
    cmp  ebx, ecx
    jge  .create

    ; rdi = &sessions[i]
    imul rax, rbx, SESSION_SIZE
    lea  rdi, [rel g_wpa2_sessions + rax]

    ; Test (ap==mac1 && client==mac2)
    lea  rsi, [rdi + OFF_AP_MAC]
    mov  rdx, r12
    call mac6_cmp
    jnz  .try_swap

    lea  rsi, [rdi + OFF_CLIENT_MAC]
    mov  rdx, r13
    call mac6_cmp
    jz   .found

.try_swap:
    imul rax, rbx, SESSION_SIZE
    lea  rdi, [rel g_wpa2_sessions + rax]

    ; Test (ap==mac2 && client==mac1)
    lea  rsi, [rdi + OFF_AP_MAC]
    mov  rdx, r13
    call mac6_cmp
    jnz  .next_i

    lea  rsi, [rdi + OFF_CLIENT_MAC]
    mov  rdx, r12
    call mac6_cmp
    jz   .found

.next_i:
    inc  ebx
    jmp  .scan

.found:
    mov  rax, rdi
    push rax
    lea  rdi, [rel str_dbg_found]
    mov  rsi, rax
    call wpa2_debug_log_session
    pop  rax
    jmp  .done

.create:
    cmp  ecx, MAX_SESSIONS
    jge  .full

    imul rax, rcx, SESSION_SIZE
    lea  rdi, [rel g_wpa2_sessions + rax]
    mov  rbx, rdi                   ; save new session ptr

    ; Zero entry (184 / 8 = 23 qwords)
    push rcx
    mov  ecx, 23
    xor  eax, eax
    rep  stosq
    pop  rcx

    ; Fill ap_mac = mac1
    lea  rdi, [rbx + OFF_AP_MAC]
    mov  rsi, r12
    mov  ecx, 6
    rep  movsb

    ; Fill client_mac = mac2
    lea  rdi, [rbx + OFF_CLIENT_MAC]
    mov  rsi, r13
    mov  ecx, 6
    rep  movsb

    inc  dword [rel g_wpa2_session_count]
    mov  rax, rbx

    push rax
    lea  rdi, [rel str_dbg_created]
    mov  rsi, rax
    call wpa2_debug_log_session
    pop  rax
    jmp  .done

.full:
    lea  rdi, [rel str_table_full]
    xor  al, al
    call log_warn
    xor  eax, eax

.done:
    pop  r13
    pop  r12
    pop  rbx
    ret

; ── mac6_cmp: compare [rsi] vs [rdx] for 6 bytes; ZF=1 if equal ─────
mac6_cmp:
    push rcx
    mov  ecx, 6
.loop:
    mov  al, [rsi + rcx - 1]
    cmp  al, [rdx + rcx - 1]
    jne  .ne
    dec  ecx
    jnz  .loop
    xor  eax, eax           ; sets ZF=1
    pop  rcx
    ret
.ne:
    mov  eax, 1             ; clears ZF
    pop  rcx
    ret

; ============================================================================
; void wpa2_process_eapol(frame, frame_len, mac_hdr_offset, llc_offset)
;
; Detects EAPOL-Key messages 1-4 and updates session table accordingly.
;
; rdi = raw frame   rsi = frame_len
; rdx = mac_hdr_offset (bytes from frame start to 802.11 MAC header)
; rcx = llc_offset     (bytes from frame start to LLC/SNAP header)
; ============================================================================
wpa2_process_eapol:
    push rbx
    push r12
    push r13
    push r14
    push r15

    mov  r12, rdi              ; r12 = frame
    mov  r13, rsi              ; r13 = frame_len
    mov  r14, rdx              ; r14 = mac_hdr_offset
    mov  r15, rcx              ; r15 = llc_offset

    ; Only process if PMK is ready
    mov  eax, [rel g_pmk_valid]
    test eax, eax
    jz   .done

    ; EAPOL payload = frame + llc_offset + 8 (skip LLC/SNAP header)
    lea  rbx, [r12 + r15 + 8]

    ; Minimum length check (EAPOL header 4 B + EAPOL-Key body 95 B = 99 B)
    lea  rax, [r15 + 107]      ; llc_offset + 8 (LLC) + 99
    cmp  r13, rax
    jb   .done

    ; EAPOL Type must be 3 (Key)
    cmp  byte [rbx + 1], EAPOL_TYPE_KEY
    jne  .done

    ; Key Descriptor must be 2 (RSN)
    cmp  byte [rbx + 4], EAPOL_DESC_RSN
    jne  .done

    ; Key Info (big-endian bytes [5..6]) → host order
    movzx ecx, byte [rbx + 5]
    shl  ecx, 8
    movzx eax, byte [rbx + 6]
    or   ecx, eax              ; ecx = Key Info (host order)

    ; Must be Pairwise (bit 3)
    test ecx, 0x0008
    jz   .done

    ; Isolate ACK(bit7) and MIC(bit8)
    mov  eax, ecx
    and  eax, 0x0180

    ; AP TA = Address2 (offset 10 from MAC header start)
    ; BSSID  = Address3 (offset 16)
    lea  rdi, [r12 + r14 + 10] ; rdi = TA
    lea  rsi, [r12 + r14 + 16] ; rsi = BSSID

    cmp  eax, 0x0080            ; ACK=1, MIC=0 → Msg 1
    je   .msg1
    cmp  eax, 0x0100            ; ACK=0, MIC=1 → Msg 2 or 4
    je   .msg2_or4
    cmp  eax, 0x0180            ; ACK=1, MIC=1 → Msg 3
    je   .msg3
    jmp  .done

; ── Msg 1: AP→STA, contains ANonce ──────────────────────────────────
.msg1:
    ; rdi=TA(AP), rsi=BSSID; use TA as ap, RA(Address1) as client
    ; Actually set ap=TA, client=Address1 (RA)
    lea  rsi, [r12 + r14 + 4]  ; rsi = Address1 (RA = client/STA)
    call wpa2_find_or_create_session
    test rax, rax
    jz   .done

    ; Copy ANonce from EAPOL offset 17
    push rax
    lea  rdi, [rax + OFF_ANONCE]
    lea  rsi, [rbx + 17]
    mov  ecx, 32
    rep  movsb
    pop  rax

    or   dword [rax + OFF_HS_STATE], 1

    ; Debug log EAPOL Msg 1
    sub  rsp, 16
    mov  [rsp], rax
    mov  rdi, 1
    lea  rsi, [r12 + r14 + 10]
    lea  rdx, [r12 + r14 + 4]
    lea  rcx, [rbx + 17]
    call wpa2_debug_log_eapol
    mov  rax, [rsp]
    add  rsp, 16

    ; Log
    sub  rsp, 16
    mov  [rsp], rax
    lea  rdi, [r12 + r14 + 10] ; rdi = AP MAC (TA)
    call wpa2_log_got_anonce
    mov  rax, [rsp]
    add  rsp, 16
    jmp  .done

; ── Msg 2 or 4: STA→AP ───────────────────────────────────────────────
.msg2_or4:
    ; If SNonce (bytes 17..48) is all-zero → Msg 4 (ignore)
    push rdi
    push rsi
    lea  rdi, [rbx + 17]
    xor  ecx, ecx
.nonce_check:
    cmp  byte [rdi + rcx], 0
    jne  .is_msg2
    inc  ecx
    cmp  ecx, 32
    jl   .nonce_check
    ; All zero → Msg 4
    pop  rsi
    pop  rdi
    jmp  .done

.is_msg2:
    pop  rsi                   ; rsi = BSSID (AP)
    pop  rdi                   ; rdi = TA (STA, but we want ap=BSSID here)
    ; find/create with ap=BSSID, client=TA
    push rdi                   ; save TA
    mov  rdi, rsi              ; ap = BSSID
    lea  rsi, [r12 + r14 + 10] ; client = TA
    call wpa2_find_or_create_session
    pop  rdx                   ; rdx = TA (original)
    test rax, rax
    jz   .done

    ; Copy SNonce
    push rax
    lea  rdi, [rax + OFF_SNONCE]
    lea  rsi, [rbx + 17]
    mov  ecx, 32
    rep  movsb

    ; Update client MAC from TA
    lea  rdi, [rax + OFF_CLIENT_MAC]
    lea  rsi, [r12 + r14 + 10]
    mov  ecx, 6
    rep  movsb
    pop  rax

    or   dword [rax + OFF_HS_STATE], 2

    ; Debug log EAPOL Msg 2
    sub  rsp, 16
    mov  [rsp], rax
    mov  rdi, 2
    lea  rsi, [r12 + r14 + 16]
    lea  rdx, [r12 + r14 + 10]
    lea  rcx, [rbx + 17]
    call wpa2_debug_log_eapol
    mov  rax, [rsp]
    add  rsp, 16

    ; Derive PTK if both nonces captured
    mov  ecx, [rax + OFF_HS_STATE]
    and  ecx, 3
    cmp  ecx, 3
    jne  .msg2_log
    sub  rsp, 16
    mov  [rsp], rax
    mov  rdi, rax
    call wpa2_derive_ptk_c
    mov  rax, [rsp]
    add  rsp, 16

.msg2_log:
    sub  rsp, 16
    mov  [rsp], rax
    lea  rdi, [r12 + r14 + 10] ; rdi = STA MAC (TA)
    call wpa2_log_got_snonce
    mov  rax, [rsp]
    add  rsp, 16
    jmp  .done

; ── Msg 3: AP→STA with MIC, re-copy ANonce ──────────────────────────
.msg3:
    lea  rsi, [r12 + r14 + 4]  ; client = RA (Address1)
    call wpa2_find_or_create_session
    test rax, rax
    jz   .done

    push rax
    lea  rdi, [rax + OFF_ANONCE]
    lea  rsi, [rbx + 17]
    mov  ecx, 32
    rep  movsb
    pop  rax

    or   dword [rax + OFF_HS_STATE], 1

    ; Debug log EAPOL Msg 3
    sub  rsp, 16
    mov  [rsp], rax
    mov  rdi, 3
    lea  rsi, [r12 + r14 + 10]
    lea  rdx, [r12 + r14 + 4]
    lea  rcx, [rbx + 17]
    call wpa2_debug_log_eapol
    mov  rax, [rsp]
    add  rsp, 16

    mov  ecx, [rax + OFF_HS_STATE]
    and  ecx, 3
    cmp  ecx, 3
    jne  .done

    sub  rsp, 16
    mov  [rsp], rax
    mov  rdi, rax
    call wpa2_derive_ptk_c
    mov  rax, [rsp]
    add  rsp, 16

.done:
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
    ret

; ============================================================================
; int wpa2_try_decrypt_frame(raw_frame, frame_len, mac_hdr_offset,
;                             out_buf, out_ip_len*)
;
; rdi=raw_frame  rsi=frame_len  rdx=mac_hdr_offset
; rcx=out_buf    r8=out_ip_len*
; rax = byte count on success, -1 on failure
; ============================================================================
wpa2_try_decrypt_frame:
    push rbp
    mov  rbp, rsp
    push rbx
    push r12
    push r13
    push r14
    push r15
    push r8                    ; [rbp-48] = out_ip_len* (5th arg — save before clobber)

    mov  r12, rdi              ; raw_frame
    mov  r13, rsi              ; frame_len
    mov  r14, rdx              ; mac_hdr_offset
    mov  r15, rcx              ; out_buf

    ; PMK must be valid
    mov  eax, [rel g_pmk_valid]
    test eax, eax
    jz   .fail_pmk

    ; 802.11 MAC header base
    lea  rbx, [r12 + r14]      ; rbx = wlan_data

    ; Compute MAC header length from Frame Control
    movzx eax, byte [rbx]
    movzx ecx, byte [rbx + 1]
    shl  ecx, 8
    or   eax, ecx              ; fc

    mov  r9d, 24               ; base hdr len
    mov  ecx, eax
    shr  ecx, 8
    and  ecx, 0x03
    cmp  ecx, 3
    jne  .no_a4
    add  r9d, 6
.no_a4:
    mov  ecx, eax
    shr  ecx, 4
    and  ecx, 0x0F
    test ecx, 0x08
    jz   .no_qos
    add  r9d, 2
.no_qos:
    test eax, 0x8000
    jz   .no_htc
    add  r9d, 4
.no_htc:
    ; r9d = mac_header_len

    ; CCMP starts right after the MAC header
    ; ccmp_len = frame_len - mac_hdr_offset - mac_header_len
    mov  ecx, r13d
    sub  ecx, r14d
    sub  ecx, r9d
    cmp  ecx, 16
    jb   .fail_short
    ; Save ccmp_data ptr and ccmp_len
    ; ccmp_data = rbx + r9
    lea  rsi, [rbx + r9]       ; rsi = ccmp_data (save in rsi for now)
    mov  r10d, ecx             ; r10d = ccmp_len

    ; Find/create session: ap=TA(+10), client=BSSID(+16)
    lea  rdi, [rbx + 10]
    lea  rsi, [rbx + 16]
    push rsi                   ; will need ccmp_data back
    push r10                   ; ccmp_len
    call wpa2_find_or_create_session
    pop  r10
    pop  rsi

    test rax, rax
    jz   .fail_session

    ; PTK must be valid
    cmp  dword [rax + OFF_PTK_VALID], 0
    je   .fail_ptk

    ; Re-compute ccmp_data (rsi was clobbered above, but rbx and r9 are stable)
    lea  rcx, [rbx + r9]       ; rcx = ccmp_data

    ; wpa2_decrypt_ccmp_c(tk, frame_hdr, hdr_len, ccmp_data, ccmp_len, out)
    lea  rdi, [rax + OFF_TK]   ; tk
    mov  rsi, rbx              ; frame_hdr
    mov  edx, r9d              ; hdr_len (32-bit fits in rdx fine)
    ; rcx = ccmp_data  (already set)
    mov  r8d, r10d             ; ccmp_len
    mov  r9,  r15              ; plaintext out = out_buf

    call wpa2_decrypt_ccmp_c

    ; rax = bytes written or -1
    cmp  eax, 0
    jl   .fail_algo

    ; Store ip_len into *out_ip_len (saved in [rbp-48])
    mov  rdx, [rbp - 48]
    mov  [rdx], eax

    ; Log success
    sub  rsp, 16
    mov  [rsp], rax
    mov  rdi, r15
    mov  rsi, rax
    call wpa2_debug_dump_plaintext
    mov  rax, [rsp]
    add  rsp, 16

    sub  rsp, 16
    mov  [rsp], rax
    mov  rdi, rax
    call wpa2_log_decrypt_ok
    mov  rax, [rsp]
    add  rsp, 16
    jmp  .done

.fail_pmk:
    mov  rdi, 1
    xor  rsi, rsi
    xor  rdx, rdx
    xor  rcx, rcx
    call wpa2_debug_log_decrypt_fail
    jmp  .fail

.fail_short:
    mov  rdi, 2
    xor  rsi, rsi
    xor  rdx, rdx
    mov  ecx, ecx
    call wpa2_debug_log_decrypt_fail
    jmp  .fail

.fail_session:
    mov  rdi, 3
    lea  rsi, [rbx + 10]
    lea  rdx, [rbx + 16]
    xor  rcx, rcx
    call wpa2_debug_log_decrypt_fail
    jmp  .fail

.fail_ptk:
    mov  rdi, 4
    lea  rsi, [rax + OFF_AP_MAC]
    lea  rdx, [rax + OFF_CLIENT_MAC]
    xor  rcx, rcx
    call wpa2_debug_log_decrypt_fail
    jmp  .fail

.fail_algo:
    mov  rdi, 5
    lea  rsi, [rbx + 10]
    lea  rdx, [rbx + 16]
    xor  rcx, rcx
    call wpa2_debug_log_decrypt_fail
    jmp  .fail

.fail:
    mov  eax, -1

.done:
    add  rsp, 8                ; discard saved r8
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
    pop  rbp
    ret
