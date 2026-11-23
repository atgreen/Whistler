(in-package #:whistler/tests)

(in-suite compile-suite)

;;; ========== End-to-end compilation tests ==========

(test return-constant
  "Returning a constant should produce 2 instructions (mov + exit)"
  (is (= 2 (w-count "(return 2)"))))

(test return-constant-value
  "Return 42 should emit mov r0, 42"
  (let ((bytes (w-body "(return 42)")))
    (is (= +alu64-mov-imm+ (nth-insn-opcode bytes 0))
        "First instruction should be mov64 imm")
    (is (= 42 (nth-insn-imm bytes 0))
        "Immediate value should be 42")))

(test let-constant-folded
  "Let binding with constant should fold away"
  (is (= 2 (w-count "(let ((x 42)) (declare (type u32 x)) (return x))"))))

(test cfg-constant-branch-folded
  "If with constant operands should fold to the taken branch"
  (is (= 2 (w-count "(let ((x 10))
                        (declare (type u32 x))
                        (if (> x 5) (return 2) (return 1)))"))))

(test cfg-constant-branch-false-path
  "If with false constant condition should take else branch"
  (let ((bytes (w-body "(let ((x 3))
                          (declare (type u32 x))
                          (if (> x 5) (return 99) (return 42)))")))
    (is (= 42 (nth-insn-imm bytes 0))
        "Should return 42 (else branch)")))

(test map-lookup-has-relocs
  "Program with map-lookup should produce map relocations"
  (let ((cu (compile-single
             (read-whistler-forms
              "(let ((key 0))
                 (declare (type u32 key))
                 (let ((val (map-lookup m key)))
                   (declare (type u64 val))
                   (if val (return 1) (return 0))))")
             :maps '((m :type :array :key-size 4
                        :value-size 8 :max-entries 1)))))
    (is (= 1 (length (whistler/compiler:cu-maps cu)))
        "Should have 1 map")
    (is (> (length (whistler/compiler:cu-map-relocs cu)) 0)
        "Should have map relocations")))

;;; ========== ELF output tests ==========

(test elf-has-magic
  "Generated ELF should have correct magic bytes"
  (let* ((cu (compile-single (read-whistler-forms "(return 0)")))
         (path "/tmp/whistler-5am-elf-test.bpf.o"))
    (unwind-protect
         (progn
           (whistler/elf:write-bpf-elf
            path
            :prog-sections (list (list "xdp"
                                       (whistler/bpf:insn-bytes
                                        (whistler/compiler:cu-insns cu))
                                       nil nil))
            :maps nil
            :license "GPL")
           (with-open-file (in path :element-type '(unsigned-byte 8))
             (let ((magic (make-array 4 :element-type '(unsigned-byte 8))))
               (read-sequence magic in)
               (is (= #x7f (aref magic 0)))
               (is (= (char-code #\E) (aref magic 1)))
               (is (= (char-code #\L) (aref magic 2)))
               (is (= (char-code #\F) (aref magic 3))))))
      (when (probe-file path)
        (delete-file path)))))

;;; ========== Multi-program and license tests ==========

(defun eval-whistler (string)
  "Read and eval each form in STRING in the whistler package."
  (dolist (form (read-whistler-forms string))
    (eval form)))

(test conflicting-licenses-rejected
  "compile-to-elf should reject programs with different licenses"
  (let ((whistler::*maps* nil)
        (whistler::*programs* nil))
    (eval-whistler "(defmap test-m :type :array :key-size 4 :value-size 8 :max-entries 1)")
    (eval-whistler "(defprog p1 (:type :xdp :section \"xdp/p1\" :license \"GPL\")
                      (return 1))")
    (eval-whistler "(defprog p2 (:type :xdp :section \"xdp/p2\" :license \"MIT\")
                      (return 2))")
    (signals error
      (whistler::compile-to-elf "/tmp/whistler-5am-license-test.bpf.o"))))

(test xdp-invalid-return-code-rejected
  "First slice of the compile-time verifier model: an out-of-range constant
   return in an XDP program is a compile-time error, while valid and
   non-constant returns compile (the latter left to the kernel verifier)."
  ;; Out-of-range constant → rejected at compile time.
  (let ((whistler::*maps* nil) (whistler::*programs* nil))
    (eval-whistler "(defprog badret (:type :xdp :section \"xdp\" :license \"GPL\")
                      (return 99))")
    (signals error
      (whistler::compile-to-elf "/tmp/whistler-5am-badret.bpf.o")))
  ;; Valid XDP action constant → compiles.
  (let ((whistler::*maps* nil) (whistler::*programs* nil))
    (eval-whistler "(defprog okret (:type :xdp :section \"xdp\" :license \"GPL\")
                      (return XDP_PASS))")
    (finishes
      (whistler::compile-to-elf "/tmp/whistler-5am-okret.bpf.o")))
  ;; Non-constant return → not checked here; left to the kernel verifier.
  (let ((whistler::*maps* nil) (whistler::*programs* nil))
    (eval-whistler "(defprog dynret (:type :xdp :section \"xdp\" :license \"GPL\")
                      (return (get-prandom-u32)))")
    (finishes
      (whistler::compile-to-elf "/tmp/whistler-5am-dynret.bpf.o"))))

(test bare-map-lookup-rejected-at-deref-sites
  "A bare (map-lookup ...) result — maybe-null — used directly as a pointer is
   a compile-time error at every syntactic deref site (load, store, kfunc arg).
   A when-let-guarded dereference compiles."
  (flet ((compiles-p (src)
           ;; Read in the whistler package so macros (when-let) and builtins
           ;; resolve, matching real program compilation.
           (let ((whistler::*maps* nil)
                 (whistler::*programs* nil)
                 (whistler::*struct-defs* (make-hash-table :test 'equal)))
             (handler-case
                 (progn (whistler::compile-program "s" "GPL"
                          '((m :type :hash :key-size 4 :value-size 8 :max-entries 1))
                          (read-whistler-forms src) :prog-type :xdp)
                        t)
               (error () nil)))))
    (is (not (compiles-p "(load u64 (map-lookup m 0) 0)"))
        "load through a bare map-lookup should be rejected")
    (is (not (compiles-p "(store u64 (map-lookup m 0) 0 1)"))
        "store through a bare map-lookup should be rejected")
    (is (not (compiles-p "(bpf-task-release (map-lookup m 0))"))
        "a bare map-lookup passed to a kfunc should be rejected")
    (is (compiles-p "(when-let ((p (map-lookup m 0))) (load u64 p 0))")
        "a when-let-guarded dereference should compile")))

(test cgroup-and-sklookup-return-codes-validated
  "Return-code validation extends to :cgroup-skb and :sk-lookup ({0,1}),
   covering the implicit trailing-value return (wrap-implicit-return)."
  ;; cgroup-skb: out-of-range trailing return rejected; {0,1} accepted.
  (let ((whistler::*maps* nil) (whistler::*programs* nil))
    (eval-whistler "(defprog cgbad (:type :cgroup-skb :section \"cgroup_skb/egress\" :license \"GPL\") 5)")
    (signals error (whistler::compile-to-elf "/tmp/whistler-5am-cgbad.bpf.o")))
  (let ((whistler::*maps* nil) (whistler::*programs* nil))
    (eval-whistler "(defprog cgok (:type :cgroup-skb :section \"cgroup_skb/egress\" :license \"GPL\") 1)")
    (finishes (whistler::compile-to-elf "/tmp/whistler-5am-cgok.bpf.o")))
  ;; sk-lookup: out-of-range rejected; SK_PASS accepted.
  (let ((whistler::*maps* nil) (whistler::*programs* nil))
    (eval-whistler "(defprog skbad (:type :sk-lookup :section \"sk_lookup\" :license \"GPL\") 7)")
    (signals error (whistler::compile-to-elf "/tmp/whistler-5am-skbad.bpf.o")))
  (let ((whistler::*maps* nil) (whistler::*programs* nil))
    (eval-whistler "(defprog skok (:type :sk-lookup :section \"sk_lookup\" :license \"GPL\") SK_PASS)")
    (finishes (whistler::compile-to-elf "/tmp/whistler-5am-skok.bpf.o"))))

(test matching-licenses-accepted
  "compile-to-elf should accept programs with the same license"
  (let ((whistler::*maps* nil)
        (whistler::*programs* nil))
    (eval-whistler "(defmap test-m :type :array :key-size 4 :value-size 8 :max-entries 1)")
    (eval-whistler "(defprog p1 (:type :xdp :section \"xdp/p1\" :license \"GPL\")
                      (return 1))")
    (eval-whistler "(defprog p2 (:type :xdp :section \"xdp/p2\" :license \"GPL\")
                      (return 2))")
    (let ((path "/tmp/whistler-5am-multi-test.bpf.o"))
      (unwind-protect
           (progn
             (whistler::compile-to-elf path)
             (is (not (null (probe-file path))) "ELF file should be created"))
        (when (probe-file path)
          (delete-file path))))))

(test defstruct-generates-distinct-host-record
  "defstruct should keep host-side record accessors distinct from BPF accessors"
  (let ((whistler::*struct-defs* (make-hash-table :test 'equal)))
    (eval-whistler "(defstruct sample-event
                      (pid u32)
                      (port u16)
                      (comm (array u8 4)))")
    (is (not (null (macro-function 'whistler::sample-event-pid)))
        "BPF accessor should remain a macro")
    (is (fboundp 'whistler::decode-sample-event)
        "Decoder should be defined")
    (is (fboundp 'whistler::make-sample-event-record)
        "Host-side record constructor should be defined")
    (let* ((bytes #(42 0 0 0 57 48 65 66 67 68 0 0))
           (decode (symbol-function 'whistler::decode-sample-event))
           (encode (symbol-function 'whistler::encode-sample-event))
           (pid (symbol-function 'whistler::sample-event-record-pid))
           (port (symbol-function 'whistler::sample-event-record-port))
           (comm (symbol-function 'whistler::sample-event-record-comm))
           (rec (funcall decode bytes)))
      (is (typep rec 'whistler::sample-event-record)
          "Decoder should return the host-side record type")
      (is (= 42 (funcall pid rec)))
      (is (= 12345 (funcall port rec)))
      (is (equalp #(65 66 67 68) (funcall comm rec)))
      (is (equalp bytes (funcall encode rec))
          "encode/decode should round-trip"))))

;;; ========== Integration: full program compilation ==========

(test count-xdp-compiles
  "The count-xdp pattern should compile to a valid program"
  (let ((cu (compile-single
             (read-whistler-forms
              "(let ((key 0))
                 (declare (type u32 key))
                 (let ((val (map-lookup pkt-count key)))
                   (declare (type u64 val))
                   (if val
                       (atomic-add val 0 1)
                       (let ((init 1))
                         (declare (type u64 init))
                         (map-update pkt-count key init 0)))))
               (return 2)")
             :maps '((pkt-count :type :array :key-size 4
                                :value-size 8 :max-entries 1)))))
    (is (> (length (whistler/compiler:cu-insns cu)) 5)
        "count-xdp should produce several instructions")
    (is (= 1 (length (whistler/compiler:cu-maps cu)))
        "Should have 1 map")))

(test synflood-example-compiles
  "The synflood-xdp example should compile without error"
  (let ((whistler::*maps* nil)
        (whistler::*programs* nil)
        (whistler::*struct-defs* (make-hash-table :test 'equal)))
    (finishes
      (load (merge-pathnames "examples/synflood-xdp.lisp"
                             (asdf:system-source-directory :whistler))))))

(test doctor-prints-report
  "doctor should emit a recognizable report."
  (let ((out (with-output-to-string (s)
               (let ((*standard-output* s))
                 (whistler::doctor)))))
    (is (not (null (search "Whistler doctor" out))))
    (is (not (null (search "doctor checks completed" out))))))

(test typed-struct-map-helpers
  "Struct-valued map helpers should use generated encode/decode functions."
  (let ((whistler::*struct-defs* (make-hash-table :test 'equal)))
    (eval-whistler "(defstruct stat-entry
                      (packets u64)
                      (drops u64))")
    (let* ((map-info (whistler/loader::make-map-info
                      :name "stats" :key-size 4 :value-size 16))
           (record (whistler::make-stat-entry-record :packets 10 :drops 2))
           (encoded (whistler::encode-stat-entry record))
           (orig-update (symbol-function 'whistler/loader:map-update))
           (orig-lookup (symbol-function 'whistler/loader:map-lookup)))
      (unwind-protect
           (progn
             (setf (symbol-function 'whistler/loader:map-update)
                   (lambda (info key-bytes value-bytes &key (flags 0))
                     (declare (ignore flags))
                     (is (eq map-info info))
                     (is (equalp #(0 0 0 0) key-bytes))
                     (is (equalp encoded value-bytes))
                     :ok))
             (is (eq :ok (whistler/loader:map-update-struct-int
                          map-info 0 record 'whistler::stat-entry)))
             (setf (symbol-function 'whistler/loader:map-lookup)
                   (lambda (info key-bytes)
                     (is (eq map-info info))
                     (is (equalp #(0 0 0 0) key-bytes))
                     encoded))
             (let ((decoded (whistler/loader:map-lookup-struct-int
                             map-info 0 'whistler::stat-entry)))
               (is (= 10 (whistler::stat-entry-record-packets decoded)))
               (is (= 2 (whistler::stat-entry-record-drops decoded)))))
        (setf (symbol-function 'whistler/loader:map-update) orig-update
              (symbol-function 'whistler/loader:map-lookup) orig-lookup)))))

(test typed-struct-key-helpers
  "Struct-key helpers should use generated key codecs."
  (let ((whistler::*struct-defs* (make-hash-table :test 'equal)))
    (eval-whistler "(defstruct flow-key
                      (src u32)
                      (dst u32))")
    (let* ((map-info (whistler/loader::make-map-info
                      :name "flows" :key-size 8 :value-size 8))
           (key-rec (whistler::make-flow-key-record :src 1 :dst 2))
           (encoded-key (whistler::encode-flow-key key-rec))
           (orig-delete (symbol-function 'whistler/loader:map-delete))
           (orig-next (symbol-function 'whistler/loader:map-get-next-key)))
      (unwind-protect
           (progn
             (setf (symbol-function 'whistler/loader:map-delete)
                   (lambda (info key-bytes)
                     (is (eq map-info info))
                     (is (equalp encoded-key key-bytes))
                     :deleted))
             (is (eq :deleted
                     (whistler/loader:map-delete-struct
                      map-info key-rec 'whistler::flow-key)))
             (setf (symbol-function 'whistler/loader:map-get-next-key)
                   (lambda (info key-bytes)
                     (is (eq map-info info))
                     (is (equalp encoded-key key-bytes))
                     encoded-key))
             (let ((decoded (whistler/loader:map-get-next-key-struct
                             map-info 'whistler::flow-key key-rec)))
               (is (= 1 (whistler::flow-key-record-src decoded)))
               (is (= 2 (whistler::flow-key-record-dst decoded)))))
        (setf (symbol-function 'whistler/loader:map-delete) orig-delete
              (symbol-function 'whistler/loader:map-get-next-key) orig-next)))))

(test import-kernel-struct-expands-against-running-kernel
  "BTF field records carry a 6th element (the member's type id); the
   accessor generator must accept it. Needs a readable vmlinux BTF."
  (if (probe-file "/sys/kernel/btf/vmlinux")
      (let ((expansion (macroexpand-1
                        '(whistler:import-kernel-struct whistler::task_struct
                          whistler::pid whistler::tgid))))
        (is (search "TASK-STRUCT-PID"
                    (prin1-to-string expansion))))
      (skip "no /sys/kernel/btf/vmlinux")))

(test setsockopt-helper-is-known
  "bpf_setsockopt (49) takes five arguments: ctx, level, optname,
   optval pointer, optlen."
  (is (= 49 (whistler/compiler:helper-id "SETSOCKOPT")))
  (is (equal '(5 5) (multiple-value-list (whistler/compiler:helper-arity "SETSOCKOPT")))))

(defmacro with-kernel-helpers (&body body)
  "Run BODY when the running kernel's BTF describes its helpers."
  `(if (whistler/compiler:kernel-helper "GET-CURRENT-PID-TGID")
       (progn ,@body)
       (skip "no readable vmlinux BTF")))

(defun read-generated-helpers (path)
  "The *uapi-helpers* list in a file written by gen-helper-table."
  (let ((*package* (find-package '#:whistler/compiler)))
    (with-open-file (in path)
      (loop for form = (read in nil in)
            until (eq form in)
            when (and (consp form) (eq (first form) 'defparameter))
              return (second (third form))))))

(test helper-table-matches-the-uapi-header
  "src/helper-table.lisp is generated from bpf.h and committed. Where this
   host has bpf.h, regenerate it and compare: every helper both know must
   agree. Helpers only the header has mean the table is older than the
   header, which is a note to run make helper-table, not a failure."
  (let ((header "/usr/include/linux/bpf.h")
        (out (format nil "/tmp/whistler-test-helpers-~d.lisp" (sb-posix:getpid))))
    (if (not (probe-file header))
        (skip "no /usr/include/linux/bpf.h on this host")
        (unwind-protect
             (progn
               (sb-ext:run-program sb-ext:*runtime-pathname*
                                   (list "--script"
                                         (namestring (asdf:system-relative-pathname
                                                      "whistler" "scripts/gen-helper-table.lisp"))
                                         header out)
                                   :output nil :error nil)
               (let* ((fresh (read-generated-helpers out))
                      (newer '()))
                 (is (plusp (length fresh)))
                 (dolist (entry fresh)
                   (let ((committed (assoc (car entry) whistler/compiler:*uapi-helpers*
                                           :test #'string=)))
                     (if committed
                         (is (equal entry committed)
                             "~a: header says ~s, committed table ~s"
                             (car entry) (cdr entry) (cdr committed))
                         (push (car entry) newer))))
                 (when newer
                   (skip "~d helpers in ~a are newer than src/helper-table.lisp; run make helper-table"
                         (length newer) header))))
          (when (probe-file out) (delete-file out))))))

(defparameter *btf-hidden-argument-helpers* '("TIMER-SET-CALLBACK")
  "Helpers whose kernel wrapper takes an argument the program doesn't
   pass: the verifier supplies bpf_timer_set_callback's third, aux.")

(test helper-table-agrees-with-kernel-btf
  "IDs and arities in the generated table match the running kernel's BTF
   wherever BTF can tell. trace_printk is variadic, so BTF's five fixed
   slots say nothing about it; a verifier-supplied argument makes BTF
   overcount (*btf-hidden-argument-helpers*)."
  (with-kernel-helpers
    (dolist (entry whistler/compiler:*uapi-helpers*)
      (let ((kernel (whistler/compiler:kernel-helper (car entry))))
        (when kernel
          (is (= (car kernel) (getf (cdr entry) :id))
              "~a: table id ~d, kernel id ~d"
              (car entry) (getf (cdr entry) :id) (car kernel))
          (when (and (listp (cdr kernel)) (not (getf (cdr entry) :variadic))
                     (not (member (car entry) *btf-hidden-argument-helpers*
                                  :test #'string=)))
            (is (= (length (cdr kernel)) (length (getf (cdr entry) :args)))
                "~a: table arity ~d, kernel arity ~d"
                (car entry) (length (getf (cdr entry) :args)) (length (cdr kernel)))))))))

(test helper-compiles-to-its-id
  (let* ((bytes (w-body "(return (get-numa-node-id))"))
         (call (find-opcode bytes +jmp-call+)))
    (is (not (null call)))
    (is (= 42 (nth-insn-imm bytes call)))))

(test helper-newer-than-the-table-resolves-through-btf
  "A helper the committed table lacks -- simulated by hiding one -- still
   compiles, with the ID and arity the kernel's BTF gives."
  (with-kernel-helpers
    (let ((whistler/compiler::*uapi-helper-index*
            (let ((copy (make-hash-table :test 'equal)))
              (maphash (lambda (k v) (setf (gethash k copy) v))
                       whistler/compiler::*uapi-helper-index*)
              (remhash "GET-NUMA-NODE-ID" copy)
              copy)))
      (let* ((bytes (w-body "(return (get-numa-node-id))"))
             (call (find-opcode bytes +jmp-call+)))
        (is (= 42 (nth-insn-imm bytes call))))
      (is (equal '(0 0) (multiple-value-list
                         (whistler/compiler:helper-arity "GET-NUMA-NODE-ID")))))))

(defun compile-error-message (body)
  (handler-case (progn (w-body body) nil)
    (error (e) (princ-to-string e))))

(test helper-arity-is-checked
  "Arity comes from the prototype, and the error shows it."
  (let ((message (or (compile-error-message "(return (get-numa-node-id 1))") "")))
    (is (search "expects 0 arguments, got 1" message)))
  (let ((message (or (compile-error-message
                      "(let ((b (struct-alloc 8))) (setsockopt b 6 1001 b) (return 1))")
                     "")))
    (is (search "expects 5 arguments, got 4" message))
    (is (search "(setsockopt bpf-socket level optname optval optlen)" message))
    (is (search "long bpf_setsockopt(void *bpf_socket" message))))

(test variadic-helper-takes-two-to-five-arguments
  "bpf_trace_printk(fmt, fmt_size, ...) takes up to three more."
  (is (search "expects 2-5 arguments, got 1"
              (or (compile-error-message
                   "(let ((b (struct-alloc 8))) (trace-printk b) (return 0))")
                  "")))
  (dolist (body '("(let ((b (struct-alloc 8))) (trace-printk b 8) (return 0))"
                  "(let ((b (struct-alloc 8))) (trace-printk b 8 1 2 3) (return 0))"))
    (is (null (compile-error-message body)) "~a should compile" body)))

(test helper-never-hides-a-macro
  "bpf_loop is a helper, but LOOP must still expand as CL's macro; and a
   user's own macro named like a helper expands too."
  (is (= 181 (whistler/compiler:helper-id "LOOP")))
  (is (null (whistler/compiler:builtin-helper-p 'loop)))
  (let ((pkg (make-package "WHISTLER-TEST-HELPER-MACRO" :use '())))
    (unwind-protect
         (let ((sym (intern "JIFFIES64" pkg)))
           (is (whistler/compiler:builtin-helper-p sym))
           (setf (macro-function sym) (lambda (form env) (declare (ignore form env)) 0))
           (is (null (whistler/compiler:builtin-helper-p sym))))
      (delete-package pkg))))

(test helper-stubs-carry-the-prototype
  "whistler/helpers gives editors each helper's argument list and C
   prototype. whistler-user sees it; the whistler package stays clean;
   LOOP stays CL's."
  (require :sb-introspect)
  (is (equal '(whistler/helpers::bpf-socket whistler/helpers::level
               whistler/helpers::optname whistler/helpers::optval
               whistler/helpers::optlen)
             (funcall (find-symbol "FUNCTION-LAMBDA-LIST" "SB-INTROSPECT")
                      'whistler/helpers:setsockopt)))
  (is (search "long bpf_setsockopt("
              (documentation 'whistler/helpers:setsockopt 'function)))
  (signals error (funcall 'whistler/helpers:setsockopt 1 2 3 4 5))
  (is (eq 'whistler/helpers:setsockopt (find-symbol "SETSOCKOPT" '#:whistler-user)))
  ;; Test bodies are read in whistler, so the symbol may exist; no stub does.
  (is (not (fboundp (find-symbol "SETSOCKOPT" '#:whistler))))
  (is (eq 'cl:loop (find-symbol "LOOP" '#:whistler-user)))
  (is (null (find-symbol "LOOP" '#:whistler/helpers))))

(defun btf-ctx-fields (struct-name)
  "STRUCT-NAME's fields as the BTF resolver sees them, or NIL without BTF."
  (when whistler/compiler:*ctx-btf-resolver*
    (funcall whistler/compiler:*ctx-btf-resolver* struct-name)))

(test static-socket-ctx-tables-agree-with-kernel-btf
  "The static tables stand in for BTF when it's missing, so every field
   they list must have the kernel's type and offset."
  (dolist (struct-name '("bpf_sock" "bpf_sock_ops"))
    (let ((kernel (btf-ctx-fields struct-name))
          (static (cdr (assoc struct-name whistler/compiler:*ctx-struct-fields*
                              :test #'string=))))
      (if (null kernel)
          (skip "no readable vmlinux BTF")
          (dolist (field static)
            (let ((k (find (symbol-name (first field)) kernel
                           :key (lambda (f) (symbol-name (first f)))
                           :test #'string=)))
              ;; princ drops the package: static types are whistler/compiler
              ;; symbols, BTF's are whistler symbols.
              (is (equal (list (princ-to-string (second field)) (third field))
                         (and k (list (princ-to-string (second k)) (third k))))
                  "~a.~a: static ~s, kernel ~s"
                  struct-name (first field) (rest field) (rest k))))))))

(test sockops-constants-agree-with-kernel-btf
  (with-kernel-helpers
    (let ((enums (whistler::btf-enum-values (whistler::ensure-vmlinux-btf))))
      (dolist (entry whistler/compiler:*builtin-constants*)
        (when (or (search "BPF_SOCK_OPS_" (car entry))
                  (search "TCP_BPF_" (car entry)))
          (is (eql (gethash (car entry) enums) (cdr entry))
              "~a: curated ~d, kernel ~s"
              (car entry) (cdr entry) (gethash (car entry) enums)))))))

(test cgroup-sock-ctx-is-bpf-sock
  "cgroup/sock_create and friends get struct bpf_sock, where family is
   at offset 4 -- not bpf_sock_ops, where it is at 20."
  (is (= 4 (nth-value 1 (whistler/compiler:ctx-resolve-field
                         :cgroup-sock 'whistler::family))))
  (is (= 20 (nth-value 1 (whistler/compiler:ctx-resolve-field
                          :sock-ops 'whistler::family)))))

(test sock-ops-defaults-to-the-sockops-section
  (let ((whistler::*programs* '()))
    (eval (first (read-whistler-forms "(defprog so (:type :sock-ops) 1)")))
    (is (string= "sockops" (getf (rest (first whistler::*programs*)) :section)))))

(test sock-ops-rejects-a-return-code-outside-zero-one
  (let ((message (handler-case
                     (progn (whistler::compile-program "sockops" "GPL" nil '((return 2))
                                                       :prog-type :sock-ops)
                            nil)
                   (error (e) (princ-to-string e)))))
    (is (search "not a valid" (or message "")))))

(test core-field-index-finds-union-members
  "reply shares the args union at member 1; fields the list doesn't know
   have no index, so no CO-RE reloc is emitted for them."
  (let ((defs (make-hash-table :test 'equal)))
    (is (= 0 (whistler/btf::struct-field-index defs "bpf_sock_ops" 'whistler::op)))
    (is (= 1 (whistler/btf::struct-field-index defs "bpf_sock_ops" 'whistler::reply)))
    (is (= 32 (whistler/btf::struct-field-index defs "bpf_sock_ops" 'whistler::sk-txhash)))
    (is (= 9 (whistler/btf::struct-field-index defs "bpf_sock" 'whistler::dst-port)))
    (is (null (whistler/btf::struct-field-index defs "bpf_sk_lookup" 'whistler::family)))))

(test setf-load-is-store
  "(setf (load TYPE PTR OFF) V) is (store TYPE PTR OFF V); the offset
   defaults to 0 as it does for load. LOAD is CL:LOAD, so this can't be
   a setf expander."
  (is (equalp (w-body "(let ((p (struct-alloc 8)))
                         (store u32 p 4 7) (return 0))")
              (w-body "(let ((p (struct-alloc 8)))
                         (setf (load u32 p 4) 7) (return 0))")))
  (is (equalp (w-body "(let ((p (struct-alloc 8)))
                         (store u64 p 0 7) (return 0))")
              (w-body "(let ((p (struct-alloc 8)))
                         (setf (load u64 p) 7) (return 0))")))
  (is (equalp (w-body "(let ((p (struct-alloc 8)) (q (struct-alloc 8)))
                         (store u32 p 0 1) (store u16 q 2 2) (return 0))")
              (w-body "(let ((p (struct-alloc 8)) (q (struct-alloc 8)))
                         (setf (load u32 p 0) 1 (load u16 q 2) 2) (return 0))"))))

(defun ctx-core-relocs (prog-type section body-string)
  (whistler/compiler:cu-core-relocs
   (whistler::compile-program section "GPL" nil (read-whistler-forms body-string)
                              :prog-type prog-type)))

(defun btf-access-strings (relocs section)
  "The CO-RE access strings RELOCS put in the BTF string table."
  (let* ((btf (whistler/btf:generate-btf-and-ext
               (make-hash-table :test 'equal) (list section) (list relocs)))
         (text (map 'string #'code-char btf)))
    (remove-if-not (lambda (s) (and (plusp (length s)) (char= (char s 0) #\0)
                                    (find #\: s)))
                   (uiop:split-string text :separator (string (code-char 0))))))

(test core-reloc-for-an-array-element-names-the-element
  "user_ip6 is member 2 of bpf_sock_addr. Element 2 of it is 0:2:2; the
   bare 0:2 would let a loader relocate the access to element 0."
  (let ((relocs (ctx-core-relocs :cgroup-sock-addr "cgroup/connect6"
                                 "(return (if (= (ctx user-ip6 2) 0) 1 1))")))
    (is (= 1 (length relocs)))
    (is (equal '("bpf_sock_addr" "user_ip6" 2) (rest (first relocs))))
    (is (equal '("0:2:2") (btf-access-strings relocs "cgroup/connect6")))))

(test core-reloc-for-a-scalar-field-has-no-element
  (let ((relocs (ctx-core-relocs :cgroup-sock-addr "cgroup/connect4"
                                 "(return (if (= (ctx user-port) 0) 1 1))")))
    (is (equal '("0:3") (btf-access-strings relocs "cgroup/connect4")))))

(test core-ctx-struct-btf-keeps-array-members
  "libbpf indexes 0:2:2 into the member's BTF type, so user_ip6 must be
   emitted as u32[4], not u32."
  (let* ((relocs (ctx-core-relocs :cgroup-sock-addr "cgroup/connect6"
                                  "(return (if (= (ctx user-ip6 2) 0) 1 1))"))
         (path (format nil "/tmp/whistler-test-btf-~d.btf" (sb-posix:getpid))))
    (unwind-protect
         (progn
           (with-open-file (f path :direction :output :element-type '(unsigned-byte 8)
                                   :if-exists :supersede)
             (write-sequence (whistler/btf:generate-btf-and-ext
                              (make-hash-table :test 'equal)
                              (list "cgroup/connect6") (list relocs))
                             f))
           (let ((field (find "USER-IP6"
                              (whistler::btf-ctx-struct-fields
                               (whistler::read-vmlinux-btf path) "bpf_sock_addr")
                              :key (lambda (f) (symbol-name (first f)))
                              :test #'string=)))
             (is (equal "(ARRAY U32 4)" (princ-to-string (second field))))
             (is (= 8 (third field)))))
      (when (probe-file path) (delete-file path)))))

(test unreadable-btf-falls-back-to-the-helper-table
  "BTF that exists but won't parse must act like no BTF: every helper in
   the generated table still resolves, and nothing signals."
  (let ((path (format nil "/tmp/whistler-test-bad-btf-~d" (sb-posix:getpid))))
    (with-open-file (f path :direction :output :if-exists :supersede)
      (write-string "garbage" f))
    (unwind-protect
         (let ((whistler::*vmlinux-btf-path* path))
           (whistler:reset-vmlinux-btf-cache)
           (is (= 5 (whistler/compiler:builtin-helper-p 'whistler::ktime-get-ns)))
           (is (= 42 (whistler/compiler:builtin-helper-p 'whistler::get-numa-node-id)))
           (is (null (whistler/compiler:kernel-helper "GET-NUMA-NODE-ID")))
           (finishes (whistler::install-helper-stubs)))
      (delete-file path)
      (whistler:reset-vmlinux-btf-cache))))

(test cgroup-sock-in-the-sockops-section-is-an-error
  "Before :sock-ops existed, sockops programs were declared :cgroup-sock.
   That now means struct bpf_sock, so (ctx family) would silently read
   the wrong offset; refuse the combination and name the fix."
  (let ((message (handler-case
                     (progn (macroexpand-1
                             (first (read-whistler-forms
                                     "(defprog so (:type :cgroup-sock :section \"sockops\") 1)")))
                            nil)
                   (error (e) (princ-to-string e)))))
    (is (search ":sock-ops" (or message "")))))

(test redefining-a-defprog-replaces-it
  "Interactive use: re-evaluating a fixed defprog must replace the broken
   one, as defun does, not leave it there to break compile-to-elf."
  (let ((whistler::*programs* '()))
    (eval (first (read-whistler-forms "(defprog a (:type :xdp) (no-such-form))")))
    (eval (first (read-whistler-forms "(defprog b (:type :xdp) XDP_DROP)")))
    (let ((warned nil))
      (handler-bind ((whistler::redefinition-warning
                       (lambda (c) (setf warned t) (muffle-warning c))))
        (eval (first (read-whistler-forms "(defprog a (:type :xdp) XDP_PASS)"))))
      (is-true warned "redefinition is a style warning, as for defun"))
    (is (equal '("B" "A") (mapcar (lambda (p) (symbol-name (first p)))
                                  whistler::*programs*))
        "still two programs, A keeping its place")
    (is (search "XDP_PASS" (prin1-to-string (getf (rest (second whistler::*programs*)) :body))))
    (finishes (whistler::compile-to-elf
               (format nil "/tmp/whistler-test-redef-~d.o" (sb-posix:getpid))))
    (delete-file (format nil "/tmp/whistler-test-redef-~d.o" (sb-posix:getpid)))))

(test redefining-a-defmap-replaces-it
  (let ((whistler::*maps* '()))
    (eval (first (read-whistler-forms
                  "(defmap m :type :hash :key-size 4 :value-size 4 :max-entries 8)")))
    (eval (first (read-whistler-forms
                  "(defmap n :type :array :key-size 4 :value-size 8 :max-entries 1)")))
    (handler-bind ((whistler::redefinition-warning #'muffle-warning))
      (eval (first (read-whistler-forms
                    "(defmap m :type :hash :key-size 4 :value-size 8 :max-entries 64)"))))
    (is (equal '("N" "M") (mapcar (lambda (m) (symbol-name (first m))) whistler::*maps*)))
    (is (= 64 (getf (rest (second whistler::*maps*)) :max-entries)))))

(defun count-matches (needle haystack)
  (loop for start = 0 then (1+ pos)
        for pos = (search needle haystack :start2 start)
        while pos count t))

(test compile-to-elf-names-the-failing-program
  "With definitions accumulated from a REPL session, the error must say
   which defprog to fix, and how to drop one that is no longer wanted."
  (let ((whistler::*programs* '())
        (whistler::*maps* '()))
    (eval (first (read-whistler-forms "(defprog fine (:type :xdp) XDP_PASS)")))
    (eval (first (read-whistler-forms "(defprog oops (:type :xdp) (no-such-form 1))")))
    (let ((message (handler-case
                       (progn (whistler::compile-to-elf "/tmp/whistler-test-never-written.o")
                              nil)
                     (error (e) (princ-to-string e)))))
      (is (search "OOPS" (or message "")))
      (is (search "unknown form: NO-SUCH-FORM" (or message "")))
      (is (search "evaluate a corrected (defprog OOPS ...)" (or message "")))
      (is (= 1 (count-matches "unknown form" (or message ""))))
      (is (search "reset-compilation-state" (or message ""))))))

(test book-helper-table-matches-the-helper-table
  "The book's table of common helpers is written by hand; its IDs and
   argument counts must be the generated table's. Rows whose count is
   -- are reached through other forms (map-lookup, tail-call)."
  (with-open-file (in (asdf:system-relative-pathname
                       "whistler" "book/src/language/helpers.md"))
    (loop for line = (read-line in nil)
          while line
          when (and (> (length line) 3) (string= "| `" line :end2 3))
            do (let* ((cells (mapcar (lambda (c) (string-trim " `" c))
                                     (uiop:split-string line :separator "|")))
                      (name (string-upcase (second cells)))
                      (id (parse-integer (third cells)))
                      (args (fourth cells)))
                 (is (eql id (whistler/compiler:helper-id name))
                     "~a: book says id ~d, table ~s" name id
                     (whistler/compiler:helper-id name))
                 (unless (string= args "--")
                   (multiple-value-bind (min max) (whistler/compiler:helper-arity name)
                     (is (string= args (if (= min max)
                                           (format nil "~d" min)
                                           (format nil "~d--~d" min max)))
                         "~a: book says ~a arguments, table ~d-~d"
                         name args min max)))))))
