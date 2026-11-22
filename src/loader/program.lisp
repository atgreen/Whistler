;;; program.lisp — BPF program relocation patching and loading
;;;
;;; SPDX-License-Identifier: MIT

(in-package #:whistler/loader)

;;; ========== Program info ==========

(defstruct prog-info
  name section-name type insns (fd -1))

;;; ========== Relocation patching ==========

(defconstant +bpf-pseudo-map-fd+ 1)

;; +r-bpf-64-64+ / +r-bpf-64-32+ come from whistler/binary.

(defun patch-map-relocations (insns rel-entries symtab map-fds)
  "Patch LD_IMM64 instructions with map FDs based on relocations.
   MAP-FDS is an alist of (symbol-name . fd).
   Returns a new byte vector with patched instructions."
  (let ((patched (copy-seq insns)))
    (dolist (rel rel-entries)
      (let* ((offset (elf-rel-offset rel))
             (sym-idx (elf-rel-sym-idx rel))
             (sym (nth sym-idx symtab))
             (map-name (elf-sym-name sym))
             (fd (cdr (assoc map-name map-fds :test #'string=))))
        (unless fd
          (error "No map FD for relocation symbol ~a" map-name))
        ;; Patch LD_IMM64: set src_reg = BPF_PSEUDO_MAP_FD (1) in byte 1 high nibble
        (setf (aref patched (+ offset 1))
              (logior (logand (aref patched (+ offset 1)) #x0f)
                      (ash +bpf-pseudo-map-fd+ 4)))
        ;; Set imm = map FD (u32 LE at offset+4)
        (setf (aref patched (+ offset 4)) (logand fd #xff))
        (setf (aref patched (+ offset 5)) (logand (ash fd -8) #xff))
        (setf (aref patched (+ offset 6)) (logand (ash fd -16) #xff))
        (setf (aref patched (+ offset 7)) (logand (ash fd -24) #xff))))
    patched))

;;; ========== Program type detection ==========

(defun section-to-prog-type (section-name)
  "Determine BPF program type from ELF section name."
  (cond
    ((or (string= section-name "xdp")
         (and (> (length section-name) 4)
              (string= (subseq section-name 0 4) "xdp/")))
     +bpf-prog-type-xdp+)
    ((or (and (>= (length section-name) 7)
              (string= (subseq section-name 0 7) "kprobe/"))
         (and (>= (length section-name) 7)
              (string= (subseq section-name 0 7) "uprobe/"))
         (and (>= (length section-name) 10)
              (string= (subseq section-name 0 10) "kretprobe/"))
         (and (>= (length section-name) 10)
              (string= (subseq section-name 0 10) "uretprobe/"))
         ;; libbpf-style multi-kprobe sections — single program,
         ;; many attach points. Same prog type as kprobe; the
         ;; expected_attach_type distinguishes.
         (and (>= (length section-name) 13)
              (string= (subseq section-name 0 13) "kprobe.multi/"))
         (and (>= (length section-name) 16)
              (string= (subseq section-name 0 16) "kretprobe.multi/")))
     +bpf-prog-type-kprobe+)
    ;; interval / profile — PERF_EVENT prog type so the kernel will
    ;; SET_BPF on a PERF_TYPE_SOFTWARE / CPU_CLOCK event. Loaded with
    ;; that prog type; the runtime attaches via attach-perf-timer
    ;; (period mode) or attach-perf-profile (per-CPU freq mode).
    ((or (and (>= (length section-name) 9)
              (string= (subseq section-name 0 9) "interval/"))
         (and (>= (length section-name) 8)
              (string= (subseq section-name 0 8) "profile/")))
     +bpf-prog-type-perf-event+)
    ;; bpftrace BEGIN/END: RAW_TRACEPOINT programs invoked once from
    ;; userspace via BPF_PROG_TEST_RUN. (bpftrace itself does exactly
    ;; this; see attached_probe.cpp: case ProbeType::special → return
    ;; BPF_PROG_TYPE_RAW_TRACEPOINT.) SYSCALL would also support
    ;; test_run, but requires BPF_F_SLEEPABLE and a stricter ctx
    ;; layout — raw_tracepoint avoids both.
    ((and (>= (length section-name) 9)
          (string= (subseq section-name 0 9) "test_run/"))
     +bpf-prog-type-raw-tracepoint+)
    ((and (>= (length section-name) 11)
          (string= (subseq section-name 0 11) "tracepoint/"))
     +bpf-prog-type-tracepoint+)
    ((or (string= section-name "classifier")
         (string= section-name "action")
         (string= section-name "tc")
         (and (> (length section-name) 3)
              (string= (subseq section-name 0 3) "tc/")))
     +bpf-prog-type-sched-cls+)
    ;; LSM program type
    ((and (>= (length section-name) 4)
          (string= (subseq section-name 0 4) "lsm/"))
     +bpf-prog-type-lsm+)
    ;; fentry/fexit — BPF_PROG_TYPE_TRACING. The expected_attach_type
    ;; distinguishes the two (24=fentry, 25=fexit).
    ((and (>= (length section-name) 7)
          (or (string= (subseq section-name 0 7) "fentry/")
              (string= (subseq section-name 0 6) "fexit/")))
     +bpf-prog-type-tracing+)
    ;; Cgroup program types
    ((and (>= (length section-name) 10)
          (string= (subseq section-name 0 10) "cgroup_skb"))
     +bpf-prog-type-cgroup-skb+)
    ((and (>= (length section-name) 7)
          (string= (subseq section-name 0 7) "cgroup/")
          (let ((rest (subseq section-name 7)))
            (or (string= rest "sock_create")
                (string= rest "sock_release")
                (string= rest "post_bind4")
                (string= rest "post_bind6"))))
     +bpf-prog-type-cgroup-sock+)
    ((and (>= (length section-name) 7)
          (string= (subseq section-name 0 7) "cgroup/")
          (let ((rest (subseq section-name 7)))
            (or (string= rest "connect4")
                (string= rest "connect6")
                (string= rest "sendmsg4")
                (string= rest "sendmsg6")
                (string= rest "bind4")
                (string= rest "bind6"))))
     +bpf-prog-type-cgroup-sock-addr+)
    ;; sockops — TCP event callbacks, attached to a cgroup.
    ((string= section-name "sockops") +bpf-prog-type-sock-ops+)
    ;; sk_lookup — listener-lookup hook, prog type 30. Must be loaded
    ;; with expected_attach_type=BPF_SK_LOOKUP and attached to a netns.
    ((or (string= section-name "sk_lookup")
         (and (>= (length section-name) 10)
              (string= (subseq section-name 0 10) "sk_lookup/")))
     +bpf-prog-type-sk-lookup+)
    (t +bpf-prog-type-socket-filter+)))

(defun section-to-expected-attach-type (section-name)
  "Determine BPF expected attach type from ELF section name.
   Returns nil for program types that don't require an expected attach type."
  (cond
    ((string= section-name "cgroup_skb/ingress") +bpf-cgroup-inet-ingress+)
    ((string= section-name "cgroup_skb/egress")  +bpf-cgroup-inet-egress+)
    ((string= section-name "cgroup/sock_create")  +bpf-cgroup-inet-sock-create+)
    ((string= section-name "cgroup/sock_release") +bpf-cgroup-inet-sock-release+)
    ((string= section-name "cgroup/connect4")     +bpf-cgroup-inet4-connect+)
    ((string= section-name "cgroup/connect6")     +bpf-cgroup-inet6-connect+)
    ((string= section-name "cgroup/sendmsg4")     +bpf-cgroup-udp4-sendmsg+)
    ((string= section-name "cgroup/sendmsg6")     +bpf-cgroup-udp6-sendmsg+)
    ((string= section-name "cgroup/bind4")        +bpf-cgroup-inet4-bind+)
    ((string= section-name "cgroup/bind6")        +bpf-cgroup-inet6-bind+)
    ((string= section-name "cgroup/post_bind4")   +bpf-cgroup-inet4-post-bind+)
    ((string= section-name "cgroup/post_bind6")   +bpf-cgroup-inet6-post-bind+)
    ((string= section-name "sockops")             +bpf-cgroup-sock-ops+)
    ((and (>= (length section-name) 4)
          (string= (subseq section-name 0 4) "lsm/"))
     +bpf-lsm-mac+)
    ((and (>= (length section-name) 7)
          (string= (subseq section-name 0 7) "fentry/"))
     +bpf-trace-fentry+)
    ((and (>= (length section-name) 6)
          (string= (subseq section-name 0 6) "fexit/"))
     +bpf-trace-fexit+)
    ((or (and (>= (length section-name) 13)
              (string= (subseq section-name 0 13) "kprobe.multi/"))
         (and (>= (length section-name) 16)
              (string= (subseq section-name 0 16) "kretprobe.multi/")))
     +bpf-trace-kprobe-multi+)
    ;; sk_lookup load REJECTS without expected_attach_type=BPF_SK_LOOKUP —
    ;; the kernel verifies prog_type + EAT pair before reading the program.
    ((or (string= section-name "sk_lookup")
         (and (>= (length section-name) 10)
              (string= (subseq section-name 0 10) "sk_lookup/")))
     +bpf-sk-lookup+)
    (t nil)))

;;; ========== Program loading ==========

(defun load-program-attempts (bpf buf attempts record-error phase)
  "Retry only EAGAIN, with a fixed syscall budget and no userspace delay.
Linux libbpf's sys_bpf_prog_load uses the same bounded EAGAIN retry rule."
  (loop for attempt from 1 to attempts
        do (handler-case
               (let ((fd (funcall bpf +bpf-prog-load+ buf 256 "prog-load")))
                 (when (> attempt 1)
                   ;; A diagnostic stream failure must not lose the new FD.
                   (ignore-errors
                     (format *trace-output* ";; BPF load recovered after ~D EAGAIN retries (~A phase)~%"
                             (1- attempt) phase)))
                 (return fd))
             (bpf-error (error)
               (funcall record-error error)
               (unless (and (= 11 (bpf-error-errno error)) (< attempt attempts))
                 (error error))))))

(defun load-program (insns prog-type license &key (log-level 0) (log-buf-size (ash 1 20))
                                                   expected-attach-type attach-btf-id (bpf #'%bpf)
                                                   (attempts 5))
  "Load a BPF program into the kernel. Returns the prog FD.
   EXPECTED-ATTACH-TYPE is required for cgroup program types.
   On failure, retries with logging. A failed retry preserves the original
   condition, retry errno and log in bpf-program-load-error (or its
   bpf-verifier-error subtype when any attempt returns EACCES).
   Each phase makes at most ATTEMPTS syscalls, retrying only EAGAIN."
  (check-type attempts (integer 1 16))
  (let* ((buf (make-attr-buf))
         (errors nil)
         (insn-count (/ (length insns) 8))
         ;; SYSCALL programs require BPF_F_SLEEPABLE; nothing else
         ;; needs special flags at load time.
         (prog-flags (if (= prog-type +bpf-prog-type-syscall+)
                         +bpf-f-sleepable+
                         0)))
    (sb-sys:with-pinned-objects (insns)
      (let ((license-bytes (sb-ext:string-to-octets license :null-terminate t)))
        (sb-sys:with-pinned-objects (license-bytes)
          (put-u32 buf 0 prog-type)
          (put-u32 buf 4 insn-count)
          (put-ptr buf 8 (sb-sys:vector-sap insns))
          (put-ptr buf 16 (sb-sys:vector-sap license-bytes))
          (put-u32 buf 24 log-level)
          (put-u32 buf 44 prog-flags)
          (when expected-attach-type
            (put-u32 buf 68 expected-attach-type))
          (when attach-btf-id
            (put-u32 buf 108 attach-btf-id))
          (when (and expected-attach-type (>= log-level 0))
            (format *trace-output* ";; load-program prog-type=~D EAT=~D btf-id=~A~%"
                    prog-type expected-attach-type attach-btf-id))
          ;; Try without log first
          (handler-case
              (load-program-attempts bpf buf attempts (lambda (error) (push error errors)) "initial")
            (bpf-error (initial-error)
              (setf initial-error (car (last errors)))
              ;; Retry with verifier log
              (let ((log-buf (make-array log-buf-size
                                         :element-type '(unsigned-byte 8)
                                         :initial-element 0)))
                (sb-sys:with-pinned-objects (log-buf)
                  (fill buf 0)
                  (put-u32 buf 0 prog-type)
                  (put-u32 buf 4 insn-count)
                  (put-ptr buf 8 (sb-sys:vector-sap insns))
                  (put-ptr buf 16 (sb-sys:vector-sap license-bytes))
                  (put-u32 buf 24 6)  ; log_level = stats + detailed
                  (put-u32 buf 28 log-buf-size)
                  (put-ptr buf 32 (sb-sys:vector-sap log-buf))
                  (put-u32 buf 44 prog-flags)
                  (when expected-attach-type
                    (put-u32 buf 68 expected-attach-type))
                  (when attach-btf-id
                    (put-u32 buf 108 attach-btf-id))
                  (handler-case
                      (load-program-attempts bpf buf attempts (lambda (error) (push error errors)) "logging")
                    (bpf-error (e)
                      (let* ((end (or (position 0 log-buf) (length log-buf)))
                             (log-str (sb-ext:octets-to-string
                                       log-buf :end end :external-format :latin-1))
                             (errno (bpf-error-errno e)))
                        ;; Logging can itself fail (notably ENOSPC), masking
                        ;; the original rejection. Preserve both errnos and
                        ;; whatever trace the kernel wrote for every failure.
                        ;; Decode bytes losslessly even if a full buffer ends
                        ;; in the middle of a UTF-8 sequence.
                        (error (if (some (lambda (error) (= 13 (bpf-error-errno error))) errors)
                                   'bpf-verifier-error 'bpf-program-load-error)
                               :context "prog-load" :errno errno
                               :initial-error initial-error :log log-str
                               :attempt-errors (nreverse errors)
                               :log-buf-size log-buf-size)))))))))))))

(defun prog-test-run (prog-fd)
  "Invoke a loaded BPF program once via BPF_PROG_TEST_RUN. Mirrors
   what libbpf's `bpf_prog_test_run_opts(fd, NULL)` does — every
   field zero, no ctx, no data, repeat=0, attr size = offsetofend of
   the full `test` struct (80, including the 4-byte padding after
   batch_size for u64 alignment). bpftrace fires BEGIN/END this way.
   Returns R0."
  (let ((buf (make-attr-buf)))
    (put-u32 buf 0 prog-fd)
    (%bpf +bpf-prog-test-run+ buf 80 "prog-test-run")
    (logior (aref buf 4)
            (ash (aref buf 5) 8)
            (ash (aref buf 6) 16)
            (ash (aref buf 7) 24))))
