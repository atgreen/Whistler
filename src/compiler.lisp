;;; -*- Mode: Lisp -*-
;;;
;;; Copyright (c) 2026 Anthony Green <green@moxielogic.com>
;;;
;;; SPDX-License-Identifier: MIT

(in-package #:whistler/compiler)

;;; Whistler compiler: shared definitions and macro expansion
;;;
;;; This file contains the canonical tables (helpers, constants, builtins),
;;; data structures (bpf-map, compilation-unit), and macro expansion logic
;;; used by the SSA pipeline (lower.lisp → ssa-opt.lisp → emit.lisp).

;;; Helper function table

(defparameter *builtin-helpers*
  '(("MAP-LOOKUP-ELEM"      . 1)
    ("MAP-UPDATE-ELEM"      . 2)
    ("MAP-DELETE-ELEM"      . 3)
    ("PROBE-READ"           . 4)
    ("KTIME-GET-NS"         . 5)
    ("TRACE-PRINTK"         . 6)
    ("GET-PRANDOM-U32"      . 7)
    ("GET-SMP-PROCESSOR-ID" . 8)
    ("TAIL-CALL"            . 12)
    ("GET-CURRENT-PID-TGID" . 14)
    ("GET-CURRENT-UID-GID"  . 15)
    ("GET-CURRENT-COMM"     . 16)
    ("REDIRECT"             . 23)
    ("PERF-EVENT-OUTPUT"    . 25)
    ("SKB-LOAD-BYTES"       . 26)
    ("PROBE-READ-STR"       . 45)
    ("GET-CURRENT-TASK"     . 35)
    ("GET-CURRENT-CGROUP-ID" . 80)
    ("PROBE-READ-KERNEL"    . 113)
    ("PROBE-READ-USER"      . 112)
    ("PROBE-READ-USER-STR"  . 114)
    ("PROBE-READ-KERNEL-STR" . 115)
    ("RINGBUF-OUTPUT"       . 130)
    ("RINGBUF-RESERVE"      . 131)
    ("RINGBUF-SUBMIT"       . 132)
    ("RINGBUF-DISCARD"      . 133)
    ("GET-SOCKET-COOKIE"    . 46)
    ("SETSOCKOPT"           . 49)
    ("GET-CURRENT-TASK-BTF" . 158)
    ("KTIME-GET-COARSE-NS"  . 160)
    ("KTIME-GET-BOOT-NS"    . 125)
    ("KTIME-GET-TAI-NS"     . 208)
    ("GET-STACKID"          . 27)
    ;; bpf_d_path(struct path *path, char *buf, u32 sz) — only
    ;; usable from specific LSM/fmod-style probes; for general
    ;; kprobe scripts the verifier rejects. We expose it under
    ;; bpftrace's `path()' macro and let the verifier surface the
    ;; per-probe limitation.
    ("D-PATH"               . 147)
    ("SEND-SIGNAL"          . 109)
    ("OVERRIDE-RETURN"      . 58)
    ("JIFFIES64"            . 118)
    ("PER-CPU-PTR"          . 153)
    ;; sk_lookup helpers — used by BPF_PROG_TYPE_SK_LOOKUP programs to
    ;; redirect connection establishment to a chosen socket.
    ("SK-LOOKUP-TCP"        . 84)
    ("SK-LOOKUP-UDP"        . 85)
    ("SK-RELEASE"           . 86)
    ("SK-ASSIGN"            . 124))
  "BPF helper functions: string name → helper ID.
   Single source of truth — referenced by the SSA pipeline via lower.lisp.")

(defparameter *helper-arg-counts*
  '(("PROBE-READ" . 3) ("PROBE-READ-USER" . 3) ("PROBE-READ-KERNEL" . 3)
    ("PROBE-READ-STR" . 3) ("PROBE-READ-USER-STR" . 3)
    ("PROBE-READ-KERNEL-STR" . 3)
    ("D-PATH" . 3)
    ("SEND-SIGNAL" . 1) ("OVERRIDE-RETURN" . 2)
    ("JIFFIES64" . 0)
    ("PER-CPU-PTR" . 2)
    ("KTIME-GET-NS" . 0) ("GET-PRANDOM-U32" . 0) ("GET-CURRENT-TASK" . 0)
    ("GET-SMP-PROCESSOR-ID" . 0) ("GET-CURRENT-CGROUP-ID" . 0)
    ("GET-CURRENT-PID-TGID" . 0) ("GET-CURRENT-UID-GID" . 0)
    ("GET-CURRENT-COMM" . 2)
    ("REDIRECT" . 2) ("PERF-EVENT-OUTPUT" . 5) ("SKB-LOAD-BYTES" . 4)
    ("TRACE-PRINTK" . 3)
    ("RINGBUF-RESERVE" . 3) ("RINGBUF-SUBMIT" . 2) ("RINGBUF-DISCARD" . 2)
    ("RINGBUF-OUTPUT" . 4)
    ("GET-SOCKET-COOKIE" . 1) ("SETSOCKOPT" . 5) ("GET-CURRENT-TASK-BTF" . 0)
    ("KTIME-GET-COARSE-NS" . 0) ("KTIME-GET-BOOT-NS" . 0) ("KTIME-GET-TAI-NS" . 0)
    ("GET-STACKID" . 3)
    ;; sk_lookup helpers
    ("SK-LOOKUP-TCP" . 5) ("SK-LOOKUP-UDP" . 5)
    ("SK-RELEASE" . 1) ("SK-ASSIGN" . 3))
  "Expected argument counts for BPF helpers that users call directly.
   BPF allows max 5 args (R1-R5). Helpers not listed here are checked
   against the running kernel's BTF when it has their arity.")

(defvar *helper-btf-resolver* nil
  "When non-nil, a function of no arguments returning a hash table that
   maps a helper's Lisp name (\"GET-CURRENT-PID-TGID\") to
   (ID . ARG-NAMES) for every helper the running kernel's BTF describes.
   ARG-NAMES is a list of strings, or :UNKNOWN when BTF names the helper
   but carries no prototype for it. Set by vmlinux.lisp at load time.
   The curated tables above win wherever they have an entry.")

(defun kernel-helper (name)
  "The running kernel's (ID . ARG-NAMES) for helper NAME, or NIL."
  (when *helper-btf-resolver*
    (let ((table (funcall *helper-btf-resolver*)))
      (when table
        (values (gethash name table))))))

(defun helper-arg-count (name)
  "Expected argument count for helper NAME, or NIL when unknown."
  (or (cdr (assoc name *helper-arg-counts* :test #'string=))
      (let ((args (cdr (kernel-helper name))))
        (when (listp args)
          (length args)))))

;;; Known kfuncs
;;;
;;; kfuncs are kernel functions the BPF program *calls*, resolved by BTF
;;; at load time (unlike helpers, which have stable integer IDs). Each
;;; entry maps a kebab Lisp name (its SYMBOL-NAME, upcased) to a plist:
;;;   :kernel   the exact kernel symbol string for BTF resolution
;;;   :args     ordered list of argument type-specs
;;;   :ret      return type-spec
;;;   :flags    list of behaviour keywords
;;; Type-specs: u8 u16 u32 u64 (unsigned ints), s32 s64 (signed ints),
;;;   void (no value), or (:ptr "kernel_struct") for a kernel pointer.
;;; Flag keywords: :acquire (result is a refcounted pointer that must be
;;;   released), :release (consumes a refcounted pointer), :ret-null
;;;   (result may be NULL and must be null-checked before use), :trusted
;;;   (args must be trusted pointers — verifier-enforced), :sleepable.
;;; Single source of truth — the defkfunc surface macro extends this table,
;;; and both the BTF emitter and the loader consume it.
(defparameter *builtin-kfuncs*
  '(("BPF-RCU-READ-LOCK"
     :kernel "bpf_rcu_read_lock"   :args ()          :ret void :flags ())
    ("BPF-RCU-READ-UNLOCK"
     :kernel "bpf_rcu_read_unlock" :args ()          :ret void :flags ())
    ("BPF-TASK-FROM-PID"
     :kernel "bpf_task_from_pid"   :args (s32)        :ret (:ptr "task_struct")
     :flags (:acquire :ret-null))
    ("BPF-TASK-RELEASE"
     :kernel "bpf_task_release"    :args ((:ptr "task_struct")) :ret void
     :flags (:release))
    ("BPF-CGROUP-FROM-ID"
     :kernel "bpf_cgroup_from_id"  :args (u64)        :ret (:ptr "cgroup")
     :flags (:acquire :ret-null))
    ("BPF-CGROUP-RELEASE"
     :kernel "bpf_cgroup_release"  :args ((:ptr "cgroup")) :ret void
     :flags (:release)))
  "Known BPF kfuncs: upcased Lisp name → signature plist. See comment above.")

(defun kfunc-spec (name)
  "Look up a kfunc signature plist by Lisp NAME (symbol or string).
   Returns NIL if NAME is not a known kfunc."
  (cdr (assoc (string-upcase (string name)) *builtin-kfuncs* :test #'string=)))

(defun builtin-kfunc-p (sym)
  "Return the kfunc signature plist if SYM names a known kfunc, or NIL."
  (and (symbolp sym) (kfunc-spec sym)))

(defun register-kfunc (name kernel args ret flags)
  "Add or replace a kfunc entry in *builtin-kfuncs*. NAME is the Lisp
   name (symbol or string); the stored key is its upcased symbol-name.
   Used by the defkfunc surface macro."
  (let ((key (string-upcase (string name)))
        (plist (list :kernel kernel :args args :ret ret :flags flags)))
    (setf *builtin-kfuncs*
          (cons (cons key plist)
                (remove key *builtin-kfuncs* :key #'car :test #'string=)))
    key))

;;; Known constants

(defparameter *builtin-constants*
  '(("XDP_ABORTED"  . 0)
    ("XDP_DROP"     . 1)
    ("XDP_PASS"     . 2)
    ("XDP_TX"       . 3)
    ("XDP_REDIRECT" . 4)
    ("BPF_ANY"      . 0)
    ("BPF_NOEXIST"  . 1)
    ("BPF_EXIST"    . 2)
    ("NULL"         . 0)
    ;; TC action codes
    ("TC_ACT_OK"       . 0)
    ("TC_ACT_SHOT"     . 2)
    ("TC_ACT_STOLEN"   . 4)
    ("TC_ACT_REDIRECT" . 7)
    ;; sk_lookup return codes
    ("SK_DROP" . 0)
    ("SK_PASS" . 1)
    ;; sockops: (ctx op) values
    ("BPF_SOCK_OPS_VOID"                   . 0)
    ("BPF_SOCK_OPS_TIMEOUT_INIT"           . 1)
    ("BPF_SOCK_OPS_RWND_INIT"              . 2)
    ("BPF_SOCK_OPS_TCP_CONNECT_CB"         . 3)
    ("BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB"  . 4)
    ("BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB" . 5)
    ("BPF_SOCK_OPS_NEEDS_ECN"              . 6)
    ("BPF_SOCK_OPS_BASE_RTT"               . 7)
    ("BPF_SOCK_OPS_RTO_CB"                 . 8)
    ("BPF_SOCK_OPS_RETRANS_CB"             . 9)
    ("BPF_SOCK_OPS_STATE_CB"               . 10)
    ("BPF_SOCK_OPS_TCP_LISTEN_CB"          . 11)
    ("BPF_SOCK_OPS_RTT_CB"                 . 12)
    ("BPF_SOCK_OPS_PARSE_HDR_OPT_CB"       . 13)
    ("BPF_SOCK_OPS_HDR_OPT_LEN_CB"         . 14)
    ("BPF_SOCK_OPS_WRITE_HDR_OPT_CB"       . 15)
    ;; sockops: flags for (sock-ops-cb-flags-set ctx flags)
    ("BPF_SOCK_OPS_RTO_CB_FLAG"            . 1)
    ("BPF_SOCK_OPS_RETRANS_CB_FLAG"        . 2)
    ("BPF_SOCK_OPS_STATE_CB_FLAG"          . 4)
    ("BPF_SOCK_OPS_RTT_CB_FLAG"            . 8)
    ("BPF_SOCK_OPS_PARSE_ALL_HDR_OPT_CB_FLAG"     . 16)
    ("BPF_SOCK_OPS_PARSE_UNKNOWN_HDR_OPT_CB_FLAG" . 32)
    ("BPF_SOCK_OPS_WRITE_HDR_OPT_CB_FLAG"  . 64)
    ;; setsockopt / getsockopt levels and BPF-only TCP options
    ("SOL_SOCKET"             . 1)
    ("SOL_IP"                 . 0)
    ("SOL_TCP"                . 6)
    ("SOL_IPV6"               . 41)
    ("TCP_BPF_IW"             . 1001)
    ("TCP_BPF_SNDCWND_CLAMP"  . 1002)
    ("TCP_BPF_DELACK_MAX"     . 1003)
    ("TCP_BPF_RTO_MIN"        . 1004)
    ("TCP_BPF_SYN"            . 1005)
    ("TCP_BPF_SYN_IP"         . 1006)
    ("TCP_BPF_SYN_MAC"        . 1007)
    ("TCP_BPF_SOCK_OPS_CB_FLAGS" . 1008))
  "BPF constants: string name → integer value.")

;;; Map type name resolution

(defun resolve-map-type (type-kw)
  (ecase type-kw
    (:hash          +bpf-map-type-hash+)
    (:lru-hash      +bpf-map-type-lru-hash+)
    (:array         +bpf-map-type-array+)
    (:prog-array    +bpf-map-type-prog-array+)
    (:percpu-hash   +bpf-map-type-percpu-hash+)
    (:lpm-trie      +bpf-map-type-lpm-trie+)
    (:percpu-array  +bpf-map-type-percpu-array+)
    (:stack-trace   +bpf-map-type-stack-trace+)
    (:ringbuf       +bpf-map-type-ringbuf+)
    (:sockmap       +bpf-map-type-sockmap+)
    (:sockhash      +bpf-map-type-sockhash+)))

;;; Data structures

(defstruct bpf-map
  name type key-size value-size max-entries (flags 0) index)

(defstruct (compilation-unit (:conc-name cu-))
  (insns '())           ; list of bpf-insn
  (maps '())            ; list of bpf-map structs
  (map-relocs '())      ; list of (insn-index map-index) for relocation
  (core-relocs '())     ; list of (byte-offset struct-name field-name) for CO-RE
  (kfunc-relocs '())    ; list of (byte-offset kfunc-name) for kfunc call patching
  (section "xdp")       ; ELF section name
  (name nil)            ; defprog name (symbol or string) for FUNC symbol
  (license "GPL"))      ; license string

;;; Compiler error reporting

(defun whistler-error (&key what where expected hint)
  "Signal a structured compiler error with context."
  (error "~&~%  error: ~a~@[~%  in: ~a~]~@[~%  expected: ~a~]~@[~%  hint: ~a~]~%"
         what where expected hint))

;;; Shared utility functions

(defun sym= (a b)
  "Compare symbols by name, ignoring package."
  (and (symbolp a) (symbolp b)
       (string= (symbol-name a) (symbol-name b))))

(defun bpf-type-p (sym)
  "Return T if SYM names a BPF type (u8, u16, u32, u64, i8, i16, i32, i64)."
  (and (symbolp sym)
       (member (symbol-name sym)
               '("U8" "U16" "U32" "U64" "I8" "I16" "I32" "I64")
               :test #'string=)))

(defun bpf-type-size (type-kw)
  "Return the size in bytes of a BPF type keyword (u8=1, u16=2, u32=4, u64=8)."
  (ecase (intern (string type-kw) :keyword)
    ((:u8 :i8) 1)
    ((:u16 :i16) 2)
    ((:u32 :i32) 4)
    ((:u64 :i64) 8)))

;;; ========== Context struct layouts ==========

(defvar *ctx-btf-resolver* nil
  "When non-nil, a function (lambda (struct-name) ...) that looks up a context
   struct in the kernel's BTF and returns fields in *ctx-struct-fields* format:
   ((field-name type offset) ...). Set by vmlinux.lisp at load time.")

(defparameter *prog-type-to-ctx-struct*
  '((:xdp              . "xdp_md")
    (:cgroup-skb        . "__sk_buff")
    (:cgroup-sock-addr  . "bpf_sock_addr")
    (:cgroup-sock       . "bpf_sock")
    (:sock-ops          . "bpf_sock_ops")
    (:tc                . "__sk_buff")
    (:sk-lookup         . "bpf_sk_lookup")))

(defparameter *ctx-struct-fields*
  '(("xdp_md" .
     ((data          u32 0)
      (data-end      u32 4)
      (data-meta     u32 8)
      (ingress-ifindex u32 12)
      (rx-queue-index u32 16)
      (egress-ifindex u32 20)))
    ("bpf_sock_addr" .
     ((user-family   u32 0)
      (user-ip4      u32 4)
      (user-ip6      (:array u32 4) 8)
      (user-port     u32 24)
      (family        u32 28)
      (type          u32 32)
      (protocol      u32 36)
      (msg-src-ip4   u32 40)
      (msg-src-ip6   (:array u32 4) 44)
      (sk            :ptr 60)))
    ;; One entry per top-level member, in kernel order: btf.lisp pairs
    ;; these with *kernel-struct-fields* by position. Other members of
    ;; the args union follow at the end.
    ("bpf_sock_ops" .
     ((op            u32 0)
      (args          (:array u32 4) 4)
      (family        u32 20)
      (remote-ip4    u32 24)
      (local-ip4     u32 28)
      (remote-ip6    (:array u32 4) 32)
      (local-ip6     (:array u32 4) 48)
      (remote-port   u32 64)
      (local-port    u32 68)
      (is-fullsock   u32 72)
      (snd-cwnd      u32 76)
      (srtt-us       u32 80)
      (bpf-sock-ops-cb-flags u32 84)
      (state         u32 88)
      (rtt-min       u32 92)
      (snd-ssthresh  u32 96)
      (rcv-nxt       u32 100)
      (snd-nxt       u32 104)
      (snd-una       u32 108)
      (mss-cache     u32 112)
      (ecn-flags     u32 116)
      (rate-delivered u32 120)
      (rate-interval-us u32 124)
      (packets-out   u32 128)
      (retrans-out   u32 132)
      (total-retrans u32 136)
      (segs-in       u32 140)
      (data-segs-in  u32 144)
      (segs-out      u32 148)
      (data-segs-out u32 152)
      (lost-out      u32 156)
      (sacked-out    u32 160)
      (sk-txhash     u32 164)
      (bytes-received u64 168)
      (bytes-acked   u64 176)
      (sk            :ptr 184)
      (skb-data      :ptr 192)
      (skb-data-end  :ptr 200)
      (skb-len       u32 208)
      (skb-tcp-flags u32 212)
      (skb-hwtstamp  u64 216)
      (reply         u32 4)
      (replylong     (:array u32 4) 4)))
    ;; cgroup/sock_create, sock_release, post_bind4/6
    ("bpf_sock" .
     ((bound-dev-if  u32 0)
      (family        u32 4)
      (type          u32 8)
      (protocol      u32 12)
      (mark          u32 16)
      (priority      u32 20)
      (src-ip4       u32 24)
      (src-ip6       (:array u32 4) 28)
      (src-port      u32 44)
      (dst-port      u16 48)
      (dst-ip4       u32 52)
      (dst-ip6       (:array u32 4) 56)
      (state         u32 72)
      (rx-queue-mapping u32 76)))
    ("__sk_buff" .
     ((len           u32 0)
      (pkt-type      u32 4)
      (mark          u32 8)
      (queue-mapping u32 12)
      (protocol      u32 16)
      (vlan-present  u32 20)
      (vlan-tci      u32 24)
      (vlan-proto    u32 28)
      (priority      u32 32)
      (ingress-ifindex u32 36)
      (ifindex       u32 40)
      (tc-index      u32 44)
      (cb            (:array u32 5) 48)
      (hash          u32 68)
      (tc-classid    u32 72)
      (data          u32 76)
      (data-end      u32 80)
      (napi-id       u32 84)
      (family        u32 88)
      (remote-ip4    u32 92)
      (local-ip4     u32 96)
      (remote-ip6    (:array u32 4) 100)
      (local-ip6     (:array u32 4) 116)
      (remote-port   u32 132)
      (local-port    u32 136)
      (data-meta     u32 140)))
    ;; sk_lookup context — fields verified against this kernel's BTF
    ;; (struct bpf_sk_lookup, size 72). remote-port is __be16 but the
    ;; surrounding 4-byte slot is what the verifier permits the program
    ;; to load; we expose it as u16 for the in-network-byte-order value.
    ("bpf_sk_lookup" .
     ((sk             :ptr 0)
      (family         u32  8)
      (protocol       u32  12)
      (remote-ip4     u32  16)
      (remote-ip6     (:array u32 4) 20)
      (remote-port    u16  36)
      (local-ip4      u32  40)
      (local-ip6      (:array u32 4) 44)
      (local-port     u32  60)
      (ingress-ifindex u32 64)))))

(defun ctx-resolve-field (prog-type field-name &optional index)
  "Resolve a context field name to (values type offset struct-name c-field-name)
   for a program type. STRUCT-NAME is the C struct name (string).
   C-FIELD-NAME is the C-style field name (string, underscores).
   For array fields, INDEX must be a compile-time constant integer.
   Tries BTF resolution first (when available), falls back to static table."
  (let* ((struct-name (cdr (assoc prog-type *prog-type-to-ctx-struct*)))
         (btf-fields (when (and struct-name *ctx-btf-resolver*)
                       (funcall *ctx-btf-resolver* struct-name)))
         (struct (or btf-fields
                     (when struct-name
                       (cdr (assoc struct-name *ctx-struct-fields* :test #'string=)))))
         (field (when struct
                  (find (symbol-name field-name) struct
                        :key (lambda (f) (symbol-name (first f)))
                        :test #'string=))))
    (unless field
      (whistler-error
       :what (format nil "unknown context field: ~a" field-name)
       :expected (if struct
                     (format nil "a field of ~a: ~{~a~^, ~}" struct-name
                             (mapcar #'first struct))
                     (format nil "program type ~a has no known context struct"
                             (or prog-type :unknown)))))
    (destructuring-bind (name ftype foffset) field
      (let ((c-field (substitute #\_ #\- (string-downcase (symbol-name name)))))
        (cond
          ;; Array field
          ((and (consp ftype) (eq (first ftype) :array))
           (unless index
             (whistler-error
              :what (format nil "~a is an array field -- index required" field-name)
              :expected (format nil "(ctx ~a INDEX)" field-name)))
           (unless (integerp index)
             (whistler-error
              :what (format nil "array index must be a compile-time constant, got ~s" index)))
           (let ((elem-type (second ftype))
                 (count (third ftype)))
             (when (or (< index 0) (>= index count))
               (whistler-error
                :what (format nil "index ~d out of bounds for ~a[~d]" index field-name count)))
             (values elem-type (+ foffset (* index (bpf-type-size elem-type)))
                     struct-name c-field)))
          ;; Pointer field
          ((eq ftype :ptr)
           (when index
             (whistler-error
              :what (format nil "~a is a pointer field -- no index allowed" field-name)))
           (values 'u64 foffset struct-name c-field))
          ;; Scalar field
          (t
           (when index
             (whistler-error
              :what (format nil "~a is a scalar field -- no index allowed" field-name)))
           (values ftype foffset struct-name c-field)))))))

(defun builtin-helper-p (sym)
  "Return the helper ID if SYM names a known BPF helper, or NIL.
   Helpers known only from the kernel's BTF never hide a macro, so
   bpf_loop doesn't stop LOOP expanding."
  (and (symbolp sym)
       (let ((name (symbol-name sym)))
         (or (cdr (assoc name *builtin-helpers* :test #'string=))
             (and (not (macro-function sym))
                  (car (kernel-helper name)))))))

;;; Builtin form recognition

(defparameter *whistler-builtins*
  '("PROGN" "LET" "LET*" "IF" "RETURN" "LOAD" "STORE" "ATOMIC-ADD"
    "MAP-LOOKUP" "MAP-UPDATE" "MAP-DELETE" "CTX-LOAD"
    "CORE-LOAD" "CORE-STORE" "CORE-CTX-LOAD"
    "MAP-UPDATE-PTR" "MAP-DELETE-PTR"
    "RINGBUF-RESERVE" "RINGBUF-SUBMIT" "RINGBUF-DISCARD"
    "STACK-ADDR" "CAST" "NOT" "WHEN" "UNLESS" "COND" "AND" "OR" "LOG2"
    "SETF" "DOTIMES" "NTOHS" "HTONS" "NTOHL" "HTONL" "NTOHLL" "HTONLL"
    "TAIL-CALL" "ASM" "DECLARE" "LD-BTF-ID")
  "Form names handled by Whistler. Do not macroexpand these.")

;; ALU and comparison operator names (used by whistler-builtin-p to prevent
;; macro expansion of forms like (+ a b) and (= a b))
(defparameter *alu-op-names*
  '("+" "-" "*" "/" "MOD" "LOGIOR" "LOGAND" "LOGXOR"
    "BIT-OR" "BIT-AND" "BIT-XOR" "ASH" "ASH-LEFT" "ASH-RIGHT" "ASH-RIGHT-SIGNED"
    "<<" ">>" ">>>"))

(defparameter *jmp-op-names*
  '("=" "/=" ">" ">=" "<" "<=" "S>" "S>=" "S<" "S<="))

(defun whistler-builtin-p (sym)
  "Return T if SYM names a Whistler built-in form or a known BPF helper."
  (and (symbolp sym)
       (let ((name (symbol-name sym)))
         (or (member name *whistler-builtins* :test #'string=)
             (member name *alu-op-names* :test #'string=)
             (member name *jmp-op-names* :test #'string=)
             (builtin-helper-p sym)
             (builtin-kfunc-p sym)))))

;;; Macro expansion
;;;
;;; Before compilation, we walk the form tree and expand any CL macros.
;;; This is what makes Whistler a real Lisp: users define macros with
;;; defmacro in their source files, and the compiler expands them into
;;; primitive forms. Full Common Lisp is available at compile time.

(defun u64-value (n)
  "N as the unsigned 64-bit value the program will actually hold.

   Folding may leave a negative intermediate — (- 0 3) is -3 — and the
   arithmetic that agrees with u64 in two's complement (+, -, *, <<, and
   the bitwise ops) can keep it. Operations whose meaning depends on the
   sign cannot: the BPF shift is logical, its division is unsigned, and
   its comparisons are unsigned, so they read the value through here."
  (ldb (byte 64 0) n))

(defun whistler-macroexpand (form)
  "Recursively expand macros in FORM. Does not descend into quoted data.
   Only expands macros that are NOT Whistler built-in forms."
  (cond
    ((atom form) form)
    ;; Don't expand inside quote
    ((sym= (car form) 'quote) form)
    (t
     (let ((head (car form)))
       (if (whistler-builtin-p head)
           ;; Known Whistler form — don't macroexpand it, just recurse into subforms
           (let ((head (car form)))
             (cond
               ;; (let/let* ((var [type] init) ...) body...) — expand inits and body
               ((or (sym= head 'let) (sym= head 'let*))
                (let ((bindings (mapcar (lambda (b)
                                         (cond
                                           ;; 3-element: (var type init) — typed
                                           ((and (consp b) (cddr b))
                                            (list (first b) (second b)
                                                  (whistler-macroexpand (third b))))
                                           ;; 2-element: (var init-or-type)
                                           ((and (consp b) (cdr b))
                                            (if (bpf-type-p (second b))
                                                ;; (var type) — typed, no init
                                                b
                                                ;; (var init) — untyped
                                                (list (first b)
                                                      (whistler-macroexpand (second b)))))
                                           ;; 1-element or atom
                                           (t b)))
                                       (second form)))
                      (body (mapcar (lambda (f)
                                     ;; Don't expand declare forms
                                     (if (and (consp f) (sym= (car f) 'declare))
                                         f
                                         (whistler-macroexpand f)))
                                   (cddr form))))
                  (list* (car form) bindings body)))
               ;; (setf ...) — handle multi-pair and accessor expansion
               ((sym= head 'setf)
                (let ((args (cdr form)))
                  (cond
                    ;; Multi-pair: (setf a 1 b 2 ...) → (progn (setf a 1) (setf b 2) ...)
                    ((> (length args) 2)
                     (let ((pairs '()))
                       (loop while args do
                         (push `(setf ,(first args) ,(second args)) pairs)
                         (setf args (cddr args)))
                       (whistler-macroexpand `(progn ,@(nreverse pairs)))))
                    ;; (setf (load TYPE PTR [OFF]) VAL) → (store TYPE PTR OFF VAL).
                    ;; LOAD is CL:LOAD, which may not get a setf expander.
                    ((and (consp (first args)) (sym= (car (first args)) 'load))
                     (destructuring-bind (type ptr &optional (off 0)) (cdr (first args))
                       (whistler-macroexpand `(store ,type ,ptr ,off ,(second args)))))
                    ;; Accessor place: (setf (accessor ...) val) — try CL setf expansion
                    ((consp (first args))
                     (let ((expanded (macroexpand-1 form)))
                       (if (not (eq expanded form))
                           (whistler-macroexpand expanded)
                           (cons (car form) (mapcar #'whistler-macroexpand (cdr form))))))
                    ;; Simple: (setf var val) — recurse normally
                    (t (cons (car form) (mapcar #'whistler-macroexpand (cdr form)))))))
               ;; Everything else — expand all arguments
               (t
                (cons (car form) (mapcar #'whistler-macroexpand (cdr form))))))
           ;; Not a builtin — try macroexpanding
           (let ((expanded (macroexpand-1 form)))
             (if (not (eq expanded form))
                 ;; Got expansion — recurse on the result
                 (whistler-macroexpand expanded)
                 ;; No expansion — recurse on arguments
                 (cons (car form) (mapcar #'whistler-macroexpand (cdr form))))))))))

;;; Constant folding on s-expressions (pre-compilation pass)

(defun constant-fold-sexpr (form)
  "Walk FORM, replacing defconstant symbols with their integer values
   and folding arithmetic on constant arguments."
  (cond
    ((null form) form)
    ;; Resolve defconstant symbols to their values
    ((and (symbolp form)
          (not (keywordp form))
          (boundp form)
          (constantp form))
     (let ((val (symbol-value form)))
       (if (integerp val) val form)))
    ((atom form) form)
    (t
     (let* ((folded (mapcar #'constant-fold-sexpr form))
            (head (car folded))
            (args (cdr folded)))
       ;; Fold IF / WHEN / UNLESS when the test is a literal integer.
       ;; bpftrace tools produce these via macros that call
       ;; getopt(name, literal-default, …) — without folding here,
       ;; the dead branch survives into the SSA optimizer where
       ;; simplify-cfg's block-merge pass can leave dangling
       ;; branch targets and crash the emitter.
       (when (and (symbolp head)
                  (consp args)
                  (integerp (first args))
                  (member (symbol-name head) '("IF" "WHEN" "UNLESS")
                          :test #'string=))
         (let* ((name (symbol-name head))
                (test (first args))
                (true-p (not (zerop test))))
           (return-from constant-fold-sexpr
             (cond
               ((string= name "IF")
                (cond (true-p (second args))
                      ((third args) (third args))
                      (t 0)))
               ((string= name "WHEN")
                (cond (true-p
                       (case (length (rest args))
                         (0 0)
                         (1 (second args))
                         (t `(progn ,@(rest args)))))
                      (t 0)))
               ((string= name "UNLESS")
                (cond ((not true-p)
                       (case (length (rest args))
                         (0 0)
                         (1 (second args))
                         (t `(progn ,@(rest args)))))
                      (t 0)))))))
       ;; Try to fold if head is an arithmetic op and all args are integers
       (if (and (symbolp head)
                args
                (every #'integerp args))
           (let ((name (symbol-name head)))
             (cond
               ((string= name "+") (reduce #'+ args))
               ((and (string= name "-") (= (length args) 1))
                (- (first args)))
               ((and (string= name "-") (>= (length args) 2))
                (reduce #'- args))
               ((string= name "*") (reduce #'* args))
               ;; BPF_DIV is unsigned; TRUNCATE on a negative operand is
               ;; not the division the program will perform.
               ((and (string= name "/") (>= (length args) 2)
                     (every (lambda (x) (/= x 0)) (rest args)))
                (reduce (lambda (a b) (truncate (u64-value a) (u64-value b)))
                        args))
               ((and (string= name "<<") (= (length args) 2))
                (ash (first args) (second args)))
               ;; `>>' is BPF_RSH, a logical shift on a 64-bit unsigned
               ;; value. CL's ASH with a negative count is arithmetic, so
               ;; a folded-negative operand has to be read as the u64 it
               ;; will actually be before shifting (whistler-tjl).
               ((and (string= name ">>") (= (length args) 2))
                (ash (u64-value (first args)) (- (second args))))
               ((and (string= name "&") (= (length args) 2))
                (logand (first args) (second args)))
               ((and (string= name "|") (= (length args) 2))
                (logior (first args) (second args)))
               ;; Comparisons fold to 1/0 — keeps the simplify-cfg pass
               ;; from blowing up on dead-branch patterns like
               ;; `(when (= 0 0) …)' that bpftrace tools generate via
               ;; getopt() of a literal flag.
               ;; These compile to the unsigned BPF comparisons, so fold
               ;; them the same way: a negative intermediate stands for a
               ;; very large u64, not a small signed one.
               ((and (string= name "=")  (= (length args) 2))
                (if (= (u64-value (first args)) (u64-value (second args))) 1 0))
               ((and (string= name "/=") (= (length args) 2))
                (if (/= (u64-value (first args)) (u64-value (second args))) 1 0))
               ((and (string= name "<")  (= (length args) 2))
                (if (< (u64-value (first args)) (u64-value (second args))) 1 0))
               ((and (string= name "<=") (= (length args) 2))
                (if (<= (u64-value (first args)) (u64-value (second args))) 1 0))
               ((and (string= name ">")  (= (length args) 2))
                (if (> (u64-value (first args)) (u64-value (second args))) 1 0))
               ((and (string= name ">=") (= (length args) 2))
                (if (>= (u64-value (first args)) (u64-value (second args))) 1 0))
               (t folded)))
           folded)))))
