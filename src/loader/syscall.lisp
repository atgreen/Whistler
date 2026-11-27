;;; syscall.lisp — Linux syscall wrappers for BPF operations
;;;
;;; SPDX-License-Identifier: MIT
;;;
;;; Uses SBCL's sb-alien for direct syscall access. No CFFI dependency.

(in-package #:whistler/loader)

;;; ========== Conditions ==========

(define-condition bpf-error (error)
  ((context :initarg :context :reader bpf-error-context)
   (errno :initarg :errno :reader bpf-error-errno))
  (:report (lambda (c s)
             (format s "BPF error in ~a: errno ~d (~a)"
                     (bpf-error-context c)
                     (bpf-error-errno c)
                     (sb-int:strerror (bpf-error-errno c))))))

(define-condition bpf-program-load-error (bpf-error)
  ((initial-error :initarg :initial-error :reader bpf-program-load-error-initial-error)
   (attempt-errors :initarg :attempt-errors :initform nil :reader bpf-program-load-error-attempt-errors)
   (log :initarg :log :reader bpf-program-load-error-log :reader bpf-verifier-error-log)
   (log-buf-size :initarg :log-buf-size :reader bpf-program-load-error-log-buf-size))
  (:report (lambda (c s)
             (if (slot-boundp c 'initial-error)
                 (format s "BPF program load failed: initial ~a; logging retry errno ~d (~a); verifier log ~d/~d bytes; attempt errnos ~S~%~a"
                         (bpf-program-load-error-initial-error c)
                         (bpf-error-errno c) (sb-int:strerror (bpf-error-errno c))
                         (length (bpf-program-load-error-log c))
                         (bpf-program-load-error-log-buf-size c)
                         (mapcar #'bpf-error-errno (bpf-program-load-error-attempt-errors c))
                         (bpf-program-load-error-log c))
                 ;; Keep explicitly constructed legacy verifier conditions
                 ;; printable when callers provide only the original :LOG.
                 (format s "BPF verifier rejected program~%~a" (bpf-program-load-error-log c))))))

(define-condition bpf-verifier-error (bpf-program-load-error) ())

;;; ========== Syscall numbers ==========
;;; x86-64 has its own table; aarch64 uses the generic asm-generic/unistd.h one.

#-(or x86-64 arm64)
(error "whistler/loader needs syscall numbers for this architecture ~
        (only x86-64 and aarch64 are supported).")

(defconstant +sys-bpf+ #+x86-64 321 #+arm64 280)
(defconstant +sys-perf-event-open+ #+x86-64 298 #+arm64 241)
(defconstant +sys-ioctl+ #+x86-64 16 #+arm64 29)

;;; ========== BPF commands ==========

(defconstant +bpf-map-create+ 0)
(defconstant +bpf-map-lookup-elem+ 1)
(defconstant +bpf-map-update-elem+ 2)
(defconstant +bpf-map-delete-elem+ 3)
(defconstant +bpf-map-get-next-key+ 4)
(defconstant +bpf-prog-load+ 5)
(defconstant +bpf-obj-pin+ 6)
(defconstant +bpf-obj-get+ 7)
(defconstant +bpf-prog-test-run+ 10)
(defconstant +bpf-link-create+ 28)

;;; ========== BPF map types ==========

(defconstant +bpf-map-type-hash+ 1)
(defconstant +bpf-map-type-array+ 2)
(defconstant +bpf-map-type-percpu-hash+ 5)
(defconstant +bpf-map-type-percpu-array+ 6)
(defconstant +bpf-map-type-lru-hash+ 9)
(defconstant +bpf-map-type-stack-trace+ 7)
(defconstant +bpf-map-type-ringbuf+ 27)
(defconstant +bpf-map-type-sockmap+ 15)
(defconstant +bpf-map-type-sockhash+ 18)

;;; ========== BPF program types ==========

(defconstant +bpf-prog-type-socket-filter+ 1)
(defconstant +bpf-prog-type-kprobe+ 2)
(defconstant +bpf-prog-type-perf-event+ 7)
(defconstant +bpf-prog-type-sched-cls+ 3)
(defconstant +bpf-prog-type-tracepoint+ 5)
(defconstant +bpf-prog-type-xdp+ 6)
(defconstant +bpf-prog-type-cgroup-skb+ 8)
(defconstant +bpf-prog-type-cgroup-sock+ 9)
(defconstant +bpf-prog-type-cgroup-sock-addr+ 18)
(defconstant +bpf-prog-type-sock-ops+ 13)
(defconstant +bpf-prog-type-tracing+ 26)
;; Expected-attach-type values for BPF_PROG_TYPE_TRACING.
(defconstant +bpf-trace-fentry+ 24)
(defconstant +bpf-trace-fexit+  25)

;; Multi-kprobe: a single program attached to N functions in one
;; BPF_LINK_CREATE call. Kernel ≥ 5.18. The value is the kernel's
;; BPF_TRACE_KPROBE_MULTI; link_create() dispatches a KPROBE program to
;; the multi-attach path on this value alone, and prog-load will not
;; catch a wrong one — BPF_PROG_TYPE_KPROBE has no expected_attach_type
;; check, so the kernel stores whatever we send.
(defconstant +bpf-trace-kprobe-multi+ 42)
(defconstant +bpf-f-kprobe-multi-return+ 1)
(defconstant +bpf-prog-type-lsm+ 29)
(defconstant +bpf-prog-type-syscall+ 31)
(defconstant +bpf-prog-type-raw-tracepoint+ 17)
;; sk_lookup: program runs in TCP/UDP listener lookup path. Must be
;; loaded with expected_attach_type = +bpf-sk-lookup+ (36) and attached
;; via BPF_LINK_CREATE against a network-namespace fd.
(defconstant +bpf-prog-type-sk-lookup+ 30)
(defconstant +bpf-sk-lookup+ 36)
(defconstant +bpf-tcx-ingress+ 46)
(defconstant +bpf-tcx-egress+ 47)
(defconstant +bpf-f-sleepable+ #x10)

;;; ========== BPF commands (attach/detach) ==========

(defconstant +bpf-prog-attach+ 8)
(defconstant +bpf-prog-detach+ 9)

;;; ========== BPF attach types ==========

(defconstant +bpf-perf-event+ 41)
(defconstant +bpf-lsm-mac+ 27)

;;; ========== Cgroup attach types ==========

(defconstant +bpf-cgroup-inet-ingress+ 0)
(defconstant +bpf-cgroup-inet-egress+ 1)
(defconstant +bpf-cgroup-inet-sock-create+ 2)
(defconstant +bpf-cgroup-sock-ops+ 3)
(defconstant +bpf-cgroup-inet4-bind+ 8)
(defconstant +bpf-cgroup-inet6-bind+ 9)
(defconstant +bpf-cgroup-inet4-post-bind+ 12)
(defconstant +bpf-cgroup-inet6-post-bind+ 13)
(defconstant +bpf-cgroup-inet4-connect+ 10)
(defconstant +bpf-cgroup-inet6-connect+ 11)
(defconstant +bpf-cgroup-udp4-sendmsg+ 14)
(defconstant +bpf-cgroup-udp6-sendmsg+ 15)
(defconstant +bpf-cgroup-inet-sock-release+ 34)

;;; ========== Perf event constants ==========

(defconstant +perf-type-software+ 1)
(defconstant +perf-type-tracepoint+ 2)
(defconstant +perf-count-sw-cpu-clock+ 0)
(defconstant +perf-sample-raw+ 1024)
(defconstant +perf-flag-fd-cloexec+ 8)
(defconstant +perf-event-ioc-set-bpf+ #x40042408)
(defconstant +perf-event-ioc-enable+ #x2400)

;;; ========== Ring buffer constants ==========

(defconstant +bpf-ringbuf-busy-bit+ (ash 1 31))
(defconstant +bpf-ringbuf-discard-bit+ (ash 1 30))
(defconstant +bpf-ringbuf-hdr-size+ 8)

;;; ========== Low-level syscall ==========

(declaim (inline %raw-syscall))
(defun %raw-syscall (number &rest args)
  "Raw syscall via sb-alien. Handles up to 6 args."
  (apply #'sb-alien:alien-funcall
         (sb-alien:extern-alien "syscall"
                                (sb-alien:function sb-alien:long
                                                   sb-alien:long
                                                   sb-alien:long sb-alien:long
                                                   sb-alien:long sb-alien:long
                                                   sb-alien:long sb-alien:long))
         number
         (loop for i below 6
               collect (if (< i (length args))
                           (let ((a (nth i args)))
                             (etypecase a
                               (integer a)
                               (sb-sys:system-area-pointer (sb-sys:sap-int a))))
                           0))))

(defun syscall (number &rest args)
  (apply #'%raw-syscall number args))

;;; ========== Byte array helpers ==========

(defun make-attr-buf (&optional (size 256))
  "Create a zeroed bpf_attr buffer."
  (make-array size :element-type '(unsigned-byte 8) :initial-element 0))

(defun put-u32 (buf offset val)
  (setf (aref buf offset) (logand val #xff))
  (setf (aref buf (+ offset 1)) (logand (ash val -8) #xff))
  (setf (aref buf (+ offset 2)) (logand (ash val -16) #xff))
  (setf (aref buf (+ offset 3)) (logand (ash val -24) #xff)))

(defun put-u64 (buf offset val)
  (put-u32 buf offset (logand val #xffffffff))
  (put-u32 buf (+ offset 4) (logand (ash val -32) #xffffffff)))

(defun get-u32 (buf offset)
  (logior (aref buf offset)
          (ash (aref buf (+ offset 1)) 8)
          (ash (aref buf (+ offset 2)) 16)
          (ash (aref buf (+ offset 3)) 24)))

(defun put-ptr (buf offset sap)
  "Store a SAP (system area pointer) as a u64 in the buffer."
  (put-u64 buf offset (sb-sys:sap-int sap)))

;;; ========== BPF syscall wrapper ==========

(defun %bpf (cmd attr-buf attr-size context)
  "Call bpf() syscall. Returns the fd/result on success, signals bpf-error on failure."
  (sb-sys:with-pinned-objects (attr-buf)
    (let ((ret (syscall +sys-bpf+ cmd
                        (sb-sys:vector-sap attr-buf)
                        attr-size)))
      (when (< ret 0)
        (error 'bpf-error :context context
                           :errno (sb-alien:get-errno)))
      ret)))

(defun call-bpf-path-operation (command path fd bpf-call context)
  (let ((attributes (make-attr-buf))
        (path-octets (sb-ext:string-to-octets
                      (namestring (pathname path)) :null-terminate t)))
    (sb-sys:with-pinned-objects (path-octets)
      (put-ptr attributes 0 (sb-sys:vector-sap path-octets))
      (put-u32 attributes 8 fd)
      (funcall bpf-call command attributes 32 context))))

(defun pin-bpf-object (fd path &key (bpf-call #'%bpf))
  "Pin the BPF object at FD beneath bpffs."
  (call-bpf-path-operation
   +bpf-obj-pin+ path fd bpf-call (format nil "pin BPF object at ~A" path)))

(defun open-pinned-object (path &key (bpf-call #'%bpf))
  "Open a pinned BPF object and return its file descriptor."
  (call-bpf-path-operation
   +bpf-obj-get+ path 0 bpf-call (format nil "open pinned BPF object at ~A" path)))

;;; ========== Perf event open ==========

(defun %perf-event-open (attr-buf pid cpu group-fd flags)
  "Call perf_event_open() syscall."
  (sb-sys:with-pinned-objects (attr-buf)
    (let ((ret (syscall +sys-perf-event-open+
                        (sb-sys:vector-sap attr-buf)
                        pid cpu group-fd flags)))
      (when (< ret 0)
        (error 'bpf-error :context "perf_event_open"
                           :errno (sb-alien:get-errno)))
      ret)))

;;; ========== Ioctl ==========

(defun %ioctl (fd request arg)
  "Call ioctl()."
  (let ((ret (syscall +sys-ioctl+ fd request arg)))
    (when (< ret 0)
      (error 'bpf-error :context (format nil "ioctl ~x" request)
                         :errno (sb-alien:get-errno)))
    ret))

;;; ========== File helpers ==========

(defun read-file-string (path)
  "Read a file as a trimmed string. Returns nil if file doesn't exist."
  (handler-case
      (string-trim '(#\Space #\Newline #\Return #\Tab)
                   (with-open-file (f path) (read-line f)))
    (error () nil)))

(defun read-file-int (path)
  "Read an integer from a file. Returns nil if file doesn't exist."
  (let ((s (read-file-string path)))
    (when s (parse-integer s :junk-allowed t))))
