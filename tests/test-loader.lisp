(in-package #:whistler/tests)

(def-suite loader-suite
  :description "whistler/loader: ring buffer consumer lifetime, ELF header validation"
  :in whistler-suite)

(in-suite loader-suite)

(defun simulated-program-load (initial-errno retry-result log-bytes)
  "Exercise the real attribute/retry/error path without loading host BPF."
  (let ((calls 0))
    (values
     (handler-case
         (whistler/loader::load-program
          (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0)
          3 "GPL" :log-buf-size 32 :expected-attach-type 46 :attach-btf-id 17
          :bpf (lambda (command attribute size context)
                 (is (= 5 command))
                 (is (= 256 size))
                 (is (= 46 (whistler/loader::get-u32 attribute 68)))
                 (is (= 17 (whistler/loader::get-u32 attribute 108)))
                 (incf calls)
                 (when (= calls 1)
                   (is (= 0 (whistler/loader::get-u32 attribute 28)))
                   (error 'whistler/loader:bpf-error :context context :errno initial-errno))
                 (is (= 2 calls))
                 (is (= 6 (whistler/loader::get-u32 attribute 24)))
                 (is (= 32 (whistler/loader::get-u32 attribute 28)))
                 (let* ((pointer (+ (whistler/loader::get-u32 attribute 32)
                                    (ash (whistler/loader::get-u32 attribute 36) 32)))
                        (sap (sb-sys:int-sap pointer)))
                   (loop for byte across log-bytes for index from 0
                         do (setf (sb-sys:sap-ref-8 sap index) byte)))
                 (if (minusp retry-result)
                     (error 'whistler/loader:bpf-error :context context :errno (- retry-result))
                     retry-result)))
       (whistler/loader:bpf-error (error) error))
     calls)))

(test program-load-preserves-original-rejection-when-log-retry-runs-out-of-space
  (multiple-value-bind (error calls)
      (simulated-program-load 13 -28 (sb-ext:string-to-octets "invalid access"))
    (is (= 2 calls))
    (is (typep error 'whistler/loader:bpf-verifier-error))
    (is (= 13 (whistler/loader::bpf-error-errno
               (whistler/loader:bpf-program-load-error-initial-error error))))
    (is (= 28 (whistler/loader::bpf-error-errno error)))
    (is (equal "invalid access" (whistler/loader:bpf-program-load-error-log error)))
    (is (= 32 (whistler/loader:bpf-program-load-error-log-buf-size error)))
    (let ((report (princ-to-string error)))
      (is (search "errno 13" report))
      (is (search "errno 28" report))
      (is (search "invalid access" report)))))

(test program-load-preserves-non-eacces-diagnostics-and-empty-permission-errors
  (dolist (errno '(1 22 28))
    (multiple-value-bind (error calls)
        (simulated-program-load errno (- errno) #())
      (is (= 2 calls))
      (is (typep error 'whistler/loader:bpf-program-load-error))
      (is-false (typep error 'whistler/loader:bpf-verifier-error))
      (is (= errno (whistler/loader::bpf-error-errno error)))
      (is (equal "" (whistler/loader:bpf-program-load-error-log error)))
      (is (search "0/32 bytes" (princ-to-string error))))))

(test program-load-full-log-and-arbitrary-bytes-cannot-mask-original-error
  (multiple-value-bind (error calls)
      (simulated-program-load 22 -28 (make-array 32 :initial-element 255))
    (is (= 2 calls))
    (is (typep error 'whistler/loader:bpf-program-load-error))
    (is (= 32 (length (whistler/loader:bpf-program-load-error-log error))))
    (is (search "32/32 bytes" (princ-to-string error)))))

(test program-load-logging-retry-success-returns-the-live-fd
  (multiple-value-bind (fd calls) (simulated-program-load 13 91 #())
    (is (= 2 calls))
    (is (= 91 fd))))

(test program-load-first-success-does-not-retry-or-allocate-a-log
  (let ((calls 0))
    (is (= 92 (whistler/loader::load-program
               (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0)
               3 "GPL" :bpf (lambda (command attribute size context)
                             (declare (ignore command size context))
                             (incf calls)
                             (is (= 0 (whistler/loader::get-u32 attribute 28)))
                             92))))
    (is (= 1 calls))))

(test legacy-verifier-conditions-remain-printable
  (is (equal (format nil "BPF verifier rejected program~%legacy")
             (princ-to-string (make-condition 'whistler/loader:bpf-verifier-error :log "legacy")))))

(defun simulated-program-load-sequence (results &key (attempts 3))
  (let ((remaining (copy-list results)) (phases nil)
        (*trace-output* (make-string-output-stream)))
    (values
     (handler-case
         (whistler/loader::load-program
          (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0)
          3 "GPL" :attempts attempts :log-buf-size 32 :expected-attach-type 46 :attach-btf-id 17
          :bpf (lambda (command attribute size context)
                 (is (= 5 command))
                 (is (= 256 size))
                 (is (= 46 (whistler/loader::get-u32 attribute 68)))
                 (is (= 17 (whistler/loader::get-u32 attribute 108)))
                 (push (whistler/loader::get-u32 attribute 24) phases)
                 (when (plusp (whistler/loader::get-u32 attribute 28))
                   (let ((sap (sb-sys:int-sap
                               (+ (whistler/loader::get-u32 attribute 32)
                                  (ash (whistler/loader::get-u32 attribute 36) 32)))))
                     (setf (sb-sys:sap-ref-8 sap 0) (char-code #\X))))
                 (unless remaining (error "Program load exceeded the test's syscall budget"))
                 (let ((result (pop remaining)))
                   (if (minusp result)
                       (error 'whistler/loader:bpf-error :context context :errno (- result))
                       result))))
       (whistler/loader:bpf-error (error) error))
     (nreverse phases)
     (get-output-stream-string *trace-output*))))

(test program-load-eagain-recovers-before-allocating-the-diagnostic-log
  (multiple-value-bind (fd phases trace) (simulated-program-load-sequence '(-11 -11 93))
    (is (= 93 fd))
    (is (equal '(0 0 0) phases))
    (is (search "2 EAGAIN retries (initial phase)" trace))))

(test program-load-eagain-can-recover-during-the-logging-phase
  (multiple-value-bind (fd phases trace) (simulated-program-load-sequence '(-13 -11 -11 94))
    (is (= 94 fd))
    (is (equal '(0 6 6 6) phases))
    (is (search "2 EAGAIN retries (logging phase)" trace))))

(test program-load-eagain-exhaustion-preserves-every-failure-and-bounds-both-phases
  (multiple-value-bind (error phases trace)
      (simulated-program-load-sequence (make-list 10 :initial-element -11) :attempts 5)
    (is (typep error 'whistler/loader:bpf-program-load-error))
    (is-false (typep error 'whistler/loader:bpf-verifier-error))
    (is (equal '(0 0 0 0 0 6 6 6 6 6) phases))
    (is (= 11 (whistler/loader::bpf-error-errno error)))
    (is (= 11 (whistler/loader::bpf-error-errno
               (whistler/loader:bpf-program-load-error-initial-error error))))
    (is (equal (make-list 10 :initial-element 11)
               (mapcar #'whistler/loader::bpf-error-errno
                       (whistler/loader:bpf-program-load-error-attempt-errors error))))
    (is (equal "X" (whistler/loader:bpf-program-load-error-log error)))
    (is-false (search "recovered" trace))))

(test program-load-eagain-stops-at-a-permanent-error-and-preserves-the-first-one
  (dolist (permanent '(1 13 22 28))
    (multiple-value-bind (error phases trace)
        (simulated-program-load-sequence (list -11 (- permanent) -28))
      (is (equal '(0 0 6) phases))
      (is (equal (list 11 permanent 28)
                 (mapcar #'whistler/loader::bpf-error-errno
                         (whistler/loader:bpf-program-load-error-attempt-errors error))))
      (is (eql (= permanent 13) (typep error 'whistler/loader:bpf-verifier-error)))
      (is (= 11 (whistler/loader::bpf-error-errno
                 (whistler/loader:bpf-program-load-error-initial-error error))))
      (is (= 28 (whistler/loader::bpf-error-errno error)))
      (is-false (search "recovered" trace)))))

(test program-load-attempt-budget-is-validated-before-any-syscall
  (dolist (attempts '(0 17 -1 1/2))
    (signals type-error
      (whistler/loader::load-program
       #() 3 "GPL" :attempts attempts
       :bpf (lambda (&rest ignored) (declare (ignore ignored)) (error "must not load")))))
  (multiple-value-bind (error phases trace)
      (simulated-program-load-sequence '(-11 -11) :attempts 1)
    (is (equal '(0 6) phases))
    (is (typep error 'whistler/loader:bpf-program-load-error))
    (is-false (search "recovered" trace))))

(test libbpf-classifier-sections-are-sched-cls-programs
  (dolist (section '("classifier" "action" "tc" "tc/egress"))
    (is (= whistler/loader::+bpf-prog-type-sched-cls+
           (whistler/loader::section-to-prog-type section))
        "~A must load with a __sk_buff context" section)))

;;; A ring consumer owns two mmapped regions and an epoll fd, and close is
;;; the interesting path. It can be exercised without CAP_BPF and without a
;;; real ringbuf map: build the consumer over anonymous pages and a bare
;;; epoll fd, both of which an unprivileged process can create. Close then
;;; unmaps memory this process really owns and closes an fd it really holds,
;;; so nothing here can fault the image.

;; Take the page size from the loader rather than repeating a literal:
;; close-ring-consumer unmaps using its notion of a page, so a test that
;; mapped a different size would unmap the wrong span on a 16K or 64K
;; page kernel.
(defun ring-test-page-size () (whistler/loader::page-size))
(defconstant +ring-test-ring-size+ 4096)

;;; MAP_FIXED_NOREPLACE — take an address back only if it is still free,
;;; rather than evicting whatever the runtime may have put there.
(defconstant +map-fixed-noreplace+ #x100000)

(defun ring-test-ro-size ()
  (+ (ring-test-page-size) (* 2 +ring-test-ring-size+)))

(defun map-anon-pages (size &optional addr)
  "Map SIZE bytes of private anonymous memory. With ADDR, map at that exact
   address, so a region a close has unmapped becomes valid memory again."
  (sb-posix:mmap addr size
                 (logior sb-posix:prot-read sb-posix:prot-write)
                 (logior sb-posix:map-private sb-posix:map-anon
                         (if addr +map-fixed-noreplace+ 0))
                 -1 0))

(defun make-test-ring-consumer ()
  "Build a ring-consumer over anonymous pages and a real epoll fd."
  (let* ((rw (map-anon-pages (ring-test-page-size)))
         (ro (map-anon-pages (ring-test-ro-size)))
         (epoll-fd (whistler/loader::syscall
                    whistler/loader::+sys-epoll-create1+
                    whistler/loader::+epoll-cloexec+)))
    (whistler/loader::make-ring-consumer
     :map-fd -1
     :ring-size +ring-test-ring-size+
     :mmap-ptr rw
     :consumer-ptr rw
     :producer-ptr ro
     :data-ptr (sb-sys:sap+ ro (ring-test-page-size))
     :epoll-fd epoll-fd
     :callback (lambda (sap len) (declare (ignore sap len))))))

(defun stage-one-event (consumer-ptr producer-ptr data-ptr)
  "Lay one committed 4-byte event into the pages a ring consumer reads, so
   that a consumer which does read them reports an event rather than zero."
  (setf (sb-sys:sap-ref-64 consumer-ptr 0) 0)
  (setf (sb-sys:sap-ref-32 data-ptr 0) 4)
  (setf (sb-sys:sap-ref-64 producer-ptr 0)
        (logand (+ 4 whistler/loader::+bpf-ringbuf-hdr-size+ 7) (lognot 7))))

(defun fd-open-p (fd)
  (handler-case (progn (sb-posix:fcntl fd sb-posix:f-getfd) t)
    (sb-posix:syscall-error () nil)))

(defun signals-bpf-error-p (thunk)
  (handler-case (progn (funcall thunk) nil)
    (whistler/loader:bpf-error () t)))

;;; ========== Close is a one-shot operation ==========

(test closing-a-ring-consumer-twice-spares-the-reissued-fd
  (let* ((consumer (make-test-ring-consumer))
         (rw (whistler/loader::ring-consumer-mmap-ptr consumer))
         (ro (whistler/loader::ring-consumer-producer-ptr consumer))
         (epoll-fd (whistler/loader::ring-consumer-epoll-fd consumer)))
    (whistler/loader:close-ring-consumer consumer)
    ;; Take the addresses back so a second close unmaps memory we own.
    (map-anon-pages (ring-test-page-size) rw)
    (map-anon-pages (ring-test-ro-size) ro)
    ;; The kernel hands out the lowest free descriptor, so this lands on the
    ;; number the consumer just gave up.
    (let ((reused-fd (whistler/loader::syscall
                      whistler/loader::+sys-epoll-create1+
                      whistler/loader::+epoll-cloexec+)))
      (unwind-protect
           (progn
             (is (= reused-fd epoll-fd)
                 "the test needs the descriptor reissued: got ~D, wanted ~D"
                 reused-fd epoll-fd)
             (whistler/loader:close-ring-consumer consumer)
             (is (fd-open-p reused-fd)
                 "the second close closed descriptor ~D, which now belongs to something else"
                 reused-fd))
        (when (fd-open-p reused-fd)
          (sb-posix:close reused-fd))
        (sb-posix:munmap rw (ring-test-page-size))
        (sb-posix:munmap ro (ring-test-ro-size))))))

;;; ========== Reading after close ==========

(test ring-consume-refuses-a-closed-consumer
  (let* ((consumer (make-test-ring-consumer))
         (rw (whistler/loader::ring-consumer-mmap-ptr consumer))
         (ro (whistler/loader::ring-consumer-producer-ptr consumer))
         (data (whistler/loader::ring-consumer-data-ptr consumer)))
    (whistler/loader:close-ring-consumer consumer)
    ;; Make the surrendered addresses valid and event-shaped again. This is
    ;; what an unlucky reallocation looks like from the outside, and it is
    ;; what the consumer's stale pointers would read.
    (map-anon-pages (ring-test-page-size) rw)
    (map-anon-pages (ring-test-ro-size) ro)
    (stage-one-event rw ro data)
    (unwind-protect
         (is (signals-bpf-error-p
              (lambda () (whistler/loader:ring-consume consumer)))
             "ring-consume read the recycled pages instead of signalling")
      (sb-posix:munmap rw (ring-test-page-size))
      (sb-posix:munmap ro (ring-test-ro-size)))))

(test ring-poll-refuses-a-closed-consumer
  (let* ((consumer (make-test-ring-consumer))
         (rw (whistler/loader::ring-consumer-mmap-ptr consumer))
         (ro (whistler/loader::ring-consumer-producer-ptr consumer))
         (data (whistler/loader::ring-consumer-data-ptr consumer)))
    (whistler/loader:close-ring-consumer consumer)
    (map-anon-pages (ring-test-page-size) rw)
    (map-anon-pages (ring-test-ro-size) ro)
    (stage-one-event rw ro data)
    (unwind-protect
         (is (signals-bpf-error-p
              (lambda () (whistler/loader:ring-poll consumer :timeout-ms 0)))
             "ring-poll waited on a descriptor the consumer no longer owns")
      (sb-posix:munmap rw (ring-test-page-size))
      (sb-posix:munmap ro (ring-test-ro-size)))))

;;; ========== ELF header validation ==========
;;;
;;; A caller who hands the loader something that is not a BPF object should be
;;; told exactly that. The header fields only mean anything once the file has
;;; been shown to be long enough to carry them, so each read has to sit behind
;;; the check that justifies it.

(defun octets (sequence)
  (coerce sequence '(vector (unsigned-byte 8))))

(defun ascii-octets (string)
  (map '(vector (unsigned-byte 8)) #'char-code string))

(defun elf-ident-octets ()
  "The four identification bytes at the head of every ELF file."
  (octets (list #x7f (char-code #\E) (char-code #\L) (char-code #\F))))

(defun elf64-header-octets (&key (class 2) (data 1)
                                 (machine whistler/binary:+em-bpf+))
  "Build a 64-byte ELF64 header carrying the fields the loader inspects.
   Every other byte is left zero."
  (let ((header (make-array 64 :element-type '(unsigned-byte 8)
                               :initial-element 0)))
    (replace header (elf-ident-octets))
    (setf (aref header 4) class
          (aref header 5) data
          (aref header 18) (ldb (byte 8 0) machine)
          (aref header 19) (ldb (byte 8 8) machine))
    header))

(defun elf-parse-condition (bytes)
  "Write BYTES to a temp file and parse it as a BPF ELF. Returns the condition
   the parse signalled, or NIL when it parsed without complaint."
  (uiop:with-temporary-file (:stream out :pathname path
                             :element-type '(unsigned-byte 8))
    (write-sequence bytes out)
    (finish-output out)
    (handler-case (progn (whistler/loader::read-bpf-elf path) nil)
      (error (e) e))))

(defun reports-p (condition text)
  (and condition (search text (princ-to-string condition)) t))

(test a-short-non-elf-file-is-reported-as-not-an-elf
  (let ((condition (elf-parse-condition (ascii-octets "not an elf!!!"))))
    (is (not (typep condition 'sb-int:invalid-array-index-error))
        "the parser indexed past the end of the file instead of checking it: ~a"
        condition)
    (is (reports-p condition "Not an ELF file")
        "wanted a report that the file is not an ELF, got: ~a" condition)))

(test a-file-too-short-for-the-magic-is-reported-as-not-an-elf
  (dolist (length '(0 1 2 3))
    (let ((condition (elf-parse-condition (subseq (elf-ident-octets) 0 length))))
      (is (not (typep condition 'sb-int:invalid-array-index-error))
          "a ~D-byte file was indexed rather than measured: ~a" length condition)
      (is (reports-p condition "Not an ELF file")
          "wanted a report that a ~D-byte file is not an ELF, got: ~a"
          length condition))))

(test a-truncated-elf-header-is-reported-as-truncated
  (let ((condition (elf-parse-condition (subseq (elf64-header-octets) 0 32))))
    (is (not (typep condition 'sb-int:invalid-array-index-error))
        "the section-header geometry was read out of a half-length header: ~a"
        condition)
    (is (reports-p condition "Truncated ELF header")
        "wanted a report that the header is short, got: ~a" condition)))

(test a-non-bpf-elf-keeps-its-own-report
  ;; EM_X86_64 — a genuine ELF, just not one this loader can use.
  (let ((condition (elf-parse-condition (elf64-header-octets :machine 62))))
    (is (not (typep condition 'sb-int:invalid-array-index-error))
        "a well-formed header failed on an index rather than on its machine: ~a"
        condition)
    (is (reports-p condition "Not a 64-bit LE BPF ELF")
        "wanted the machine-mismatch report, got: ~a" condition)))

(test a-compiled-bpf-object-still-parses
  (uiop:with-temporary-file (:stream source :pathname source-path :type "lisp")
    (write-string "(in-package #:whistler)
                   (defprog elf-header-probe
                       (:type :xdp :section \"xdp\" :license \"GPL\")
                     (return 2))"
                  source)
    (finish-output source)
    (let ((object-path (make-pathname :type "bpf.o" :defaults source-path)))
      (unwind-protect
           (progn
             (whistler::compile-file* source-path object-path)
             (let ((elf (whistler/loader::read-bpf-elf object-path)))
               (is (string= "GPL" (whistler/loader::bpf-elf-license elf))
                   "license section did not survive the round trip")
               (is (= 1 (length (whistler/loader::bpf-elf-prog-sections elf)))
                   "wanted one program section, got ~D"
                   (length (whistler/loader::bpf-elf-prog-sections elf)))))
        (when (probe-file object-path) (delete-file object-path))))))

;;; ========== Persistent CNI objects ==========

(test named-map-replacements-reuse-only-the-requested-map
  (let* ((counter (whistler/loader::make-map-info :name "counter"))
         (scratch (whistler/loader::make-map-info :name "scratch"))
         (created nil))
    (whistler/loader::prepare-map-fds
     (list counter scratch)
     '(("counter" . 41))
     :creator (lambda (map)
                (push (whistler/loader::map-info-name map) created)
                73))
    (is (= 41 (whistler/loader:map-info-fd counter)))
    (is (= 73 (whistler/loader:map-info-fd scratch)))
    (is (equal '("scratch") created))))

(test tcx-link-attributes-name-the-program-interface-and-direction
  (let ((attributes
          (whistler/loader::make-tcx-link-attributes 17 29 "egress")))
    (is (= 17 (whistler/binary:u32 attributes 0)))
    (is (= 29 (whistler/binary:u32 attributes 4)))
    (is (= whistler/loader::+bpf-tcx-egress+
           (whistler/binary:u32 attributes 8)))
    (is (zerop (whistler/binary:u32 attributes 12)))))

(test tcx-link-attributes-reject-an-unknown-direction
  (signals error
    (whistler/loader::make-tcx-link-attributes 17 29 "sideways")))

(test pinned-object-operations-encode-the-command-fd-and-attribute-size
  (let* ((calls nil)
        (caller (lambda (command attributes size context)
                  (push (list command
                              (whistler/binary:u32 attributes 8)
                              size context)
                        calls)
                  53)))
    (is (= 53 (whistler/loader:pin-bpf-object
               31 "/sys/fs/bpf/gr8s/link" :bpf-call caller)))
    (is (= 53 (whistler/loader:open-pinned-object
               "/sys/fs/bpf/gr8s/map" :bpf-call caller)))
    (destructuring-bind (open pin) (reverse calls)
      (is (= whistler/loader::+bpf-obj-pin+ (first open)))
      (is (= 31 (second open)))
      (is (= 32 (third open)))
      (is (search "/sys/fs/bpf/gr8s/link" (fourth open)))
      (is (= whistler/loader::+bpf-obj-get+ (first pin)))
      (is (zerop (second pin)))
      (is (= 32 (third pin)))
      (is (search "/sys/fs/bpf/gr8s/map" (fourth pin))))))

;;; ========== Attach-type constants ==========
;;;
;;; A wrong attach-type constant is the quietest bug the loader can carry.
;;; BPF_PROG_TYPE_KPROBE has no expected_attach_type check, so prog-load
;;; accepts any value and stores it; the mistake only surfaces much later,
;;; as an EINVAL out of link_create with nothing in dmesg. Whistler shipped
;;; BPF_TRACE_KPROBE_MULTI as 47 (BPF_TCX_EGRESS) and four cgroup bind
;;; types off by the same kind of miscount, so pin the values down here.
;;;
;;; Two independent checks: the kernel's own header, and the kernel itself.

(defun uapi-bpf-header ()
  (find-if #'probe-file '(#p"/usr/include/linux/bpf.h")))

(defun enum-constant-values (path enum-name)
  "Parse `enum ENUM-NAME' out of the C header at PATH, returning a hash
   table of name → value. Handles both explicit initialisers and aliases
   (`BPF_PROG_RUN = BPF_PROG_TEST_RUN'), which take a neighbour's value
   without consuming one of their own."
  (let ((values (make-hash-table :test 'equal))
        (header (format nil "enum ~A {" enum-name))
        (next 0)
        (inside nil))
    (with-open-file (in path :direction :input :external-format :latin-1)
      (loop for line = (read-line in nil nil)
            while line
            for trimmed = (string-trim '(#\Space #\Tab #\Return) line)
            do (cond
                 ((not inside)
                  (when (eql 0 (search header trimmed)) (setf inside t)))
                 ((eql 0 (search "};" trimmed)) (return))
                 ((eql 0 (search "BPF_" trimmed))
                  (let* ((body (string-right-trim '(#\,) trimmed))
                         (eq-pos (position #\= body))
                         (name (string-trim '(#\Space #\Tab)
                                            (subseq body 0 (or eq-pos (length body)))))
                         (init (and eq-pos
                                    (string-trim '(#\Space #\Tab)
                                                 (subseq body (1+ eq-pos))))))
                    (cond
                      ;; Alias: borrows a value, does not advance the counter.
                      ((and init (alpha-char-p (char init 0)))
                       (setf (gethash name values) (gethash init values)))
                      (t
                       (when init
                         (setf next (parse-integer init :junk-allowed t)))
                       (setf (gethash name values) next)
                       (incf next))))))))
    values))

(test attach-type-constants-match-the-kernel-header
  (let ((header (uapi-bpf-header)))
    (if (null header)
        (pass "no /usr/include/linux/bpf.h on this host to check against")
        (let ((attach (enum-constant-values header "bpf_attach_type"))
              (prog   (enum-constant-values header "bpf_prog_type")))
          (loop for (name . value)
                  in (list (cons "BPF_TRACE_KPROBE_MULTI"
                                 whistler/loader::+bpf-trace-kprobe-multi+)
                           (cons "BPF_CGROUP_INET4_BIND"
                                 whistler/loader::+bpf-cgroup-inet4-bind+)
                           (cons "BPF_CGROUP_INET6_BIND"
                                 whistler/loader::+bpf-cgroup-inet6-bind+)
                           (cons "BPF_CGROUP_INET4_POST_BIND"
                                 whistler/loader::+bpf-cgroup-inet4-post-bind+)
                           (cons "BPF_CGROUP_INET6_POST_BIND"
                                 whistler/loader::+bpf-cgroup-inet6-post-bind+)
                           (cons "BPF_CGROUP_INET4_CONNECT"
                                 whistler/loader::+bpf-cgroup-inet4-connect+)
                           (cons "BPF_CGROUP_INET6_CONNECT"
                                 whistler/loader::+bpf-cgroup-inet6-connect+)
                           (cons "BPF_CGROUP_UDP4_SENDMSG"
                                 whistler/loader::+bpf-cgroup-udp4-sendmsg+)
                           (cons "BPF_CGROUP_UDP6_SENDMSG"
                                 whistler/loader::+bpf-cgroup-udp6-sendmsg+)
                           (cons "BPF_CGROUP_INET_SOCK_CREATE"
                                 whistler/loader::+bpf-cgroup-inet-sock-create+)
                           (cons "BPF_CGROUP_INET_SOCK_RELEASE"
                                 whistler/loader::+bpf-cgroup-inet-sock-release+)
                           (cons "BPF_CGROUP_SOCK_OPS"
                                 whistler/loader::+bpf-cgroup-sock-ops+)
                           (cons "BPF_CGROUP_INET_INGRESS"
                                 whistler/loader::+bpf-cgroup-inet-ingress+)
                           (cons "BPF_CGROUP_INET_EGRESS"
                                 whistler/loader::+bpf-cgroup-inet-egress+)
                           (cons "BPF_TRACE_FENTRY"
                                 whistler/loader::+bpf-trace-fentry+)
                           (cons "BPF_TRACE_FEXIT"
                                 whistler/loader::+bpf-trace-fexit+)
                           (cons "BPF_SK_LOOKUP"
                                 whistler/loader::+bpf-sk-lookup+)
                           (cons "BPF_TCX_INGRESS"
                                 whistler/loader::+bpf-tcx-ingress+)
                           (cons "BPF_TCX_EGRESS"
                                 whistler/loader::+bpf-tcx-egress+)
                           (cons "BPF_PERF_EVENT"
                                 whistler/loader::+bpf-perf-event+)
                           (cons "BPF_LSM_MAC"
                                 whistler/loader::+bpf-lsm-mac+))
                for expected = (gethash name attach)
                do (is (eql expected value)
                       "~A is ~D in the kernel header, ~D in the loader"
                       name expected value))
          (loop for (name . value)
                  in (list (cons "BPF_PROG_TYPE_KPROBE"
                                 whistler/loader::+bpf-prog-type-kprobe+)
                           (cons "BPF_PROG_TYPE_CGROUP_SOCK"
                                 whistler/loader::+bpf-prog-type-cgroup-sock+)
                           (cons "BPF_PROG_TYPE_CGROUP_SOCK_ADDR"
                                 whistler/loader::+bpf-prog-type-cgroup-sock-addr+)
                           (cons "BPF_PROG_TYPE_CGROUP_SKB"
                                 whistler/loader::+bpf-prog-type-cgroup-skb+)
                           (cons "BPF_PROG_TYPE_SOCK_OPS"
                                 whistler/loader::+bpf-prog-type-sock-ops+)
                           (cons "BPF_PROG_TYPE_TRACING"
                                 whistler/loader::+bpf-prog-type-tracing+)
                           (cons "BPF_PROG_TYPE_LSM"
                                 whistler/loader::+bpf-prog-type-lsm+)
                           (cons "BPF_PROG_TYPE_SK_LOOKUP"
                                 whistler/loader::+bpf-prog-type-sk-lookup+)
                           (cons "BPF_PROG_TYPE_XDP"
                                 whistler/loader::+bpf-prog-type-xdp+))
                for expected = (gethash name prog)
                do (is (eql expected value)
                       "~A is ~D in the kernel header, ~D in the loader"
                       name expected value))))))

;;; The header check above catches a miscount, but only the kernel can say
;;; whether a (prog_type, expected_attach_type) pair is one it will accept.
;;; Every cgroup section the loader maps must load; a wrong attach type for
;;; these program types is refused outright, which is how the four bind
;;; constants were found.

(defparameter *trivial-allow-program*
  (coerce #(#xb7 0 0 0 1 0 0 0    ; mov64 r0, 1
            #x95 0 0 0 0 0 0 0)   ; exit
          '(vector (unsigned-byte 8))))

(defun cgroup-section-loads-p (section)
  "Load a trivial program under SECTION's prog type and expected attach
   type. Returns T when the kernel accepts the pair."
  (let ((prog-type (whistler/loader::section-to-prog-type section))
        (attach-type (whistler/loader::section-to-expected-attach-type section)))
    (handler-case
        (let ((fd (whistler/loader::load-program
                   *trivial-allow-program* prog-type "GPL"
                   :expected-attach-type attach-type)))
          (sb-posix:close fd)
          t)
      (error () nil))))

(test every-cgroup-section-loads-with-the-attach-type-the-loader-picks
  (if (not (has-cap-bpf-p))
      (pass "no CAP_BPF on this host: cannot ask the kernel to judge the pairs")
      (dolist (section '("cgroup/sock_create" "cgroup/sock_release"
                         "cgroup/post_bind4" "cgroup/post_bind6"
                         "cgroup/bind4" "cgroup/bind6"
                         "cgroup/connect4" "cgroup/connect6"
                         "cgroup/sendmsg4" "cgroup/sendmsg6"
                         "cgroup_skb/ingress" "cgroup_skb/egress"
                         "sockops"))
        (is (cgroup-section-loads-p section)
            "the kernel refused ~A with expected_attach_type ~D"
            section
            (whistler/loader::section-to-expected-attach-type section)))))

(test kprobe-multi-attaches-with-one-link-create
  ;; A KPROBE program loads with any expected_attach_type at all, so the
  ;; attach is the only thing that can tell a right constant from a wrong
  ;; one. vfs_read and vfs_write are ftrace-attachable on any normal kernel.
  (if (not (has-cap-tracing-p))
      (pass "no CAP_BPF/CAP_PERFMON on this host: cannot attach a kprobe")
      (let ((fd (whistler/loader::load-program
                 *trivial-allow-program*
                 whistler/loader::+bpf-prog-type-kprobe+ "GPL"
                 :expected-attach-type
                 whistler/loader::+bpf-trace-kprobe-multi+)))
        (unwind-protect
             (let ((attachment
                     (handler-case
                         (whistler/loader:attach-kprobe-multi
                          fd '("vfs_read" "vfs_write"))
                       (error (e) e))))
               (is (not (typep attachment 'error))
                   "KPROBE_MULTI link create was refused: ~a" attachment)
               (unless (typep attachment 'error)
                 (whistler/loader:detach attachment)))
          (sb-posix:close fd)))))

;;; ========== Page size ==========

(test page-size-is-the-hosts-own
  ;; whistler-8hp: this returned a hard-coded 4096, which puts every
  ;; ringbuf mmap offset in the wrong place on the 16K and 64K page
  ;; kernels aarch64 ships. The kernel counts those offsets in real
  ;; pages, so the loader has to agree with the machine.
  (let ((reported (whistler/loader::page-size))
        (actual (sb-posix:getpagesize)))
    (is (= actual reported)
        "the loader thinks a page is ~D bytes; this host uses ~D"
        reported actual)
    (is (and (plusp reported) (zerop (logand reported (1- reported))))
        "a page size must be a power of two, got ~D" reported)))

(test sockops-section-maps-to-the-sock-ops-type
  (is (= whistler/loader::+bpf-prog-type-sock-ops+
         (whistler/loader::section-to-prog-type "sockops")))
  (is (= whistler/loader::+bpf-cgroup-sock-ops+
         (whistler/loader::section-to-expected-attach-type "sockops"))))

(test whistler-user-is-the-one-user-package
  "Loading the loader adds it to whistler-user; whistler-loader-user is
   the same package under its old name."
  (is (eq (find-package '#:whistler-user) (find-package '#:whistler-loader-user)))
  (is (eq 'whistler/loader:with-bpf-session
          (find-symbol "WITH-BPF-SESSION" '#:whistler-user)))
  (is (eq 'whistler/helpers:setsockopt
          (find-symbol "SETSOCKOPT" '#:whistler-user))))
