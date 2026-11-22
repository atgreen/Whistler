;;; vmlinux.lisp — Import kernel struct definitions from BTF
;;;
;;; SPDX-License-Identifier: MIT
;;;
;;; Reads /sys/kernel/btf/vmlinux at macroexpand time and generates
;;; whistler:defstruct equivalents for kernel types.

(in-package #:whistler)

;;; ========== BTF binary reader ==========

;; +btf-magic+ and the +btf-kind-*+ constants are imported from
;; whistler/binary (see packages.lisp).

(cl:defstruct vmlinux-btf
  strtab types type-data)

(cl:defstruct btf-type-info
  name-off info size/type)

(defun btf-string (strtab offset)
  (let ((end (position 0 strtab :start offset)))
    (map 'string #'code-char (subseq strtab offset (or end (length strtab))))))

(defun btf-kind (info) (logand (ash info -24) #x1f))
(defun btf-vlen (info) (logand info #xffff))

(defun read-vmlinux-btf (&optional (path "/sys/kernel/btf/vmlinux"))
  "Read and parse the vmlinux BTF blob. Returns a vmlinux-btf structure."
  (let ((bytes (with-open-file (f path :element-type '(unsigned-byte 8))
                 (let ((buf (make-array (file-length f)
                                        :element-type '(unsigned-byte 8))))
                   (read-sequence buf f)
                   buf))))
    ;; Parse header
    (let* ((magic (whistler/binary:u16 bytes 0))
           (hdr-len (whistler/binary:u32 bytes 4))
           (type-off (whistler/binary:u32 bytes 8))
           (type-len (whistler/binary:u32 bytes 12))
           (str-off (whistler/binary:u32 bytes 16))
           (str-len (whistler/binary:u32 bytes 20)))
      (unless (= magic +btf-magic+)
        (error "Not a BTF file: magic=~x" magic))
      (let ((strtab (subseq bytes (+ hdr-len str-off)
                            (+ hdr-len str-off str-len)))
            (type-data (subseq bytes (+ hdr-len type-off)
                               (+ hdr-len type-off type-len)))
            (types (make-array 1 :adjustable t :fill-pointer 1
                                 :initial-element nil)))  ; type 0 = void
        ;; Parse type records
        (let ((pos 0))
          (loop while (< pos (length type-data)) do
            (let* ((name-off (whistler/binary:u32 type-data pos))
                   (info (whistler/binary:u32 type-data (+ pos 4)))
                   (size/type (whistler/binary:u32 type-data (+ pos 8)))
                   (kind (btf-kind info))
                   (vlen (btf-vlen info)))
              (vector-push-extend
               (list :name-off name-off :info info :size size/type
                     :kind kind :vlen vlen :data-off (+ pos 12))
               types)
              ;; Advance past this record
              (cl:incf pos 12)
              ;; Skip variable-length data
              (cl:incf pos
                       (cl:case kind
                         (#.+btf-kind-int+ 4)
                         (#.+btf-kind-array+ 12)
                         ((#.+btf-kind-struct+ #.+btf-kind-union+) (* vlen 12))
                         (#.+btf-kind-enum+ (* vlen 8))
                         (#.+btf-kind-func-proto+ (* vlen 8))
                         (#.+btf-kind-var+ 4)
                         (#.+btf-kind-datasec+ (* vlen 12))
                         (#.+btf-kind-enum64+ (* vlen 12))
                         ;; BTF_KIND_DECL_TAG (17) carries a single
                         ;; __s32 component_idx after the header.
                         ;; Without consuming it, every type record
                         ;; past the first decl_tag desyncs and
                         ;; type-ids index junk.
                         (17 4)
                         (t 0))))))
        (make-vmlinux-btf :strtab strtab :types types :type-data type-data)))))

;;; ========== Struct lookup ==========

(defun btf-find-struct (vmbtf name)
  "Find a BTF struct by name. Returns (type-id type-record) or nil."
  (let ((strtab (vmlinux-btf-strtab vmbtf))
        (types (vmlinux-btf-types vmbtf)))
    (loop for id from 1 below (length types)
          for rec = (aref types id)
          when (and rec
                    (= (getf rec :kind) +btf-kind-struct+)
                    (string= (btf-string strtab (getf rec :name-off)) name))
          return (values id rec))))

(defun btf-find-var (vmbtf name)
  "Find a BTF VAR (a kernel symbol with BTF type info) by name. Returns
   the BTF type-id, or NIL. Used by lower-percpu-kaddr-call to emit an
   ld_imm64 with src_reg=BPF_PSEUDO_BTF_ID — the verifier then types
   the destination register as the symbol's actual percpu_ptr_<T>
   instead of a plain scalar."
  (let ((strtab (vmlinux-btf-strtab vmbtf))
        (types (vmlinux-btf-types vmbtf)))
    (loop for id from 1 below (length types)
          for rec = (aref types id)
          when (and rec
                    (= (getf rec :kind) +btf-kind-var+)
                    (string= (btf-string strtab (getf rec :name-off)) name))
            return id)))

(defun btf-find-func (vmbtf name)
  "Find a kernel FUNC by name. Returns (values FUNC-ID NARGS), or NIL.
   NARGS is read from the linked FUNC_PROTO's vlen."
  (let ((strtab (vmlinux-btf-strtab vmbtf))
        (types  (vmlinux-btf-types vmbtf)))
    (loop for id from 1 below (length types)
          for rec = (aref types id)
          when (and rec
                    (= (getf rec :kind) +btf-kind-func+)
                    (string= (btf-string strtab (getf rec :name-off)) name))
            return (let* ((proto-id (getf rec :size))
                          (proto    (when (and proto-id
                                               (< proto-id (length types)))
                                      (aref types proto-id)))
                          (nargs    (and proto
                                         (= (getf proto :kind) +btf-kind-func-proto+)
                                         (getf proto :vlen))))
                     (values id (or nargs 0))))))

(defun btf-enum-values (vmbtf)
  "Walk every BTF_KIND_ENUM / ENUM64 in VMBTF and return a hash table
   mapping each member name (string) → its integer value. Used to
   resolve bare identifiers like AF_INET in bpftrace scripts without
   parsing kernel headers."
  (let* ((strtab (vmlinux-btf-strtab vmbtf))
         (types  (vmlinux-btf-types vmbtf))
         (data   (vmlinux-btf-type-data vmbtf))
         (out    (make-hash-table :test 'equal)))
    (loop for id from 1 below (length types)
          for rec = (aref types id)
          when rec do
      (let ((kind (getf rec :kind))
            (vlen (getf rec :vlen))
            (off  (getf rec :data-off)))
        (cond
          ((= kind +btf-kind-enum+)
           (dotimes (i vlen)
             (let* ((mo   (+ off (* i 8)))
                    (n-off (whistler/binary:u32 data mo))
                    (raw   (whistler/binary:u32 data (+ mo 4)))
                    (val   (if (>= raw #x80000000)   ; sign-extend
                               (- raw (ash 1 32))
                               raw))
                    (name  (btf-string strtab n-off)))
               (when (plusp (length name))
                 (setf (gethash name out) val)))))
          ((= kind +btf-kind-enum64+)
           (dotimes (i vlen)
             (let* ((mo   (+ off (* i 12)))
                    (n-off (whistler/binary:u32 data mo))
                    (lo    (whistler/binary:u32 data (+ mo 4)))
                    (hi    (whistler/binary:u32 data (+ mo 8)))
                    (val   (logior lo (ash hi 32)))
                    (name  (btf-string strtab n-off)))
               (when (plusp (length name))
                 (setf (gethash name out) val)))))) ))
    out))

(defun btf-func-params (vmbtf name)
  "Find the kernel FUNC named NAME and return its parameter list as
   ((PARAM-NAME . CTX-OFFSET-IN-BYTES) ...). Empty list if the
   function isn't found or has no params. The offsets correspond to
   ctx[i] in a fentry/fexit program, where ctx is laid out as
   __u64 ctx[N] with one slot per arg."
  (let* ((strtab (vmlinux-btf-strtab vmbtf))
         (types  (vmlinux-btf-types vmbtf))
         (data   (vmlinux-btf-type-data vmbtf)))
    (loop for id from 1 below (length types)
          for rec = (aref types id)
          when (and rec
                    (= (getf rec :kind) +btf-kind-func+)
                    (string= (btf-string strtab (getf rec :name-off)) name))
            return (let* ((proto-id (getf rec :size))
                          (proto    (when (and proto-id
                                               (< proto-id (length types)))
                                      (aref types proto-id))))
                     (cond
                       ((and proto
                             (= (getf proto :kind) +btf-kind-func-proto+))
                        ;; FUNC_PROTO's vlen-many BTF_PARAM records
                        ;; live at :data-off, each one 8 bytes:
                        ;; struct btf_param { __u32 name_off; __u32 type; }.
                        ;; (data-off is relative to type-data, not bytes.)
                        (let ((base (- (getf proto :data-off) 12))) ; back to start of rec
                          (declare (ignore base))
                          (loop with off = (getf proto :data-off)
                                with vlen = (getf proto :vlen)
                                for i below vlen
                                for name-off = (whistler/binary:u32 data (+ off (* i 8)))
                                for pname = (btf-string strtab name-off)
                                collect (cons pname (* i 8)))))
                       (t '()))))))

;;; ========== Helper prototypes ==========
;;;
;;; The kernel defines every helper with BPF_CALL_n, which emits a FUNC
;;; bpf_<name>(u64, u64, u64, u64, u64): the n real parameters keep their
;;; names and the unused slots are called __ur_1, __ur_2, ... So the
;;; wrapper's FUNC_PROTO gives each helper's arity and argument names,
;;; though not its C types -- every slot is u64.

(defun btf-helper-wrappers (vmbtf)
  "Hash table: name of every five-parameter bpf_* FUNC → its real
   parameter names, with the __ur_ padding dropped."
  (let ((strtab (vmlinux-btf-strtab vmbtf))
        (types  (vmlinux-btf-types vmbtf))
        (data   (vmlinux-btf-type-data vmbtf))
        (out    (make-hash-table :test 'equal)))
    (loop for id from 1 below (length types)
          for rec = (aref types id)
          when (and rec (= (getf rec :kind) +btf-kind-func+)) do
      (let ((name  (btf-string strtab (getf rec :name-off)))
            (proto (aref types (getf rec :size))))
        (when (and (> (length name) 4)
                   (string= "bpf_" name :end2 4)
                   proto
                   (= (getf proto :kind) +btf-kind-func-proto+)
                   (= (getf proto :vlen) 5))
          (setf (gethash name out)
                (loop with off = (getf proto :data-off)
                      for i below 5
                      for pname = (btf-string strtab
                                              (whistler/binary:u32 data (+ off (* i 8))))
                      unless (and (>= (length pname) 5)
                                  (string= "__ur_" pname :end2 5))
                        collect pname)))))
    out))

(defun btf-helper-table (vmbtf)
  "Every helper in the kernel's enum bpf_func_id, as a hash table from
   its Lisp name (\"SETSOCKOPT\") to (ID . ARG-NAMES). ARG-NAMES comes
   from the bpf_<name> wrapper; failing that, from the bpf_*_<name>
   wrappers when they all agree on arity (setsockopt is implemented per
   program type: bpf_sock_ops_setsockopt, bpf_sk_setsockopt, ...).
   Otherwise it is :UNKNOWN."
  (let ((wrappers (btf-helper-wrappers vmbtf))
        (out      (make-hash-table :test 'equal)))
    (maphash
     (lambda (enum-name id)
       (when (and (> (length enum-name) 9)
                  (string= "BPF_FUNC_" enum-name :end2 9)
                  (plusp id))
         (let* ((helper (subseq enum-name 9))
                (suffix (concatenate 'string "_" helper))
                (args
                  (or (gethash (concatenate 'string "bpf_" helper) wrappers)
                      (let ((variants '()))
                        (maphash (lambda (wname wargs)
                                   (when (and (> (length wname) (length suffix))
                                              (string= suffix wname
                                                       :start2 (- (length wname)
                                                                  (length suffix))))
                                     (push (cons wname wargs) variants)))
                                 wrappers)
                        (if (and variants
                                 (= 1 (length (remove-duplicates
                                               (mapcar (lambda (v) (length (cdr v)))
                                                       variants)))))
                            (cdr (first (sort variants #'string< :key #'car)))
                            :unknown)))))
           (setf (gethash (string-upcase (substitute #\- #\_ helper)) out)
                 (cons id (if (listp args)
                              (mapcar (lambda (a) (substitute #\- #\_ a)) args)
                              args))))))
     (btf-enum-values vmbtf))
    out))

(defun btf-resolve-type (vmbtf type-id)
  "Resolve a BTF type through typedefs, const, volatile, etc.
   Returns the underlying kind, size, and name."
  (let ((types (vmlinux-btf-types vmbtf))
        (strtab (vmlinux-btf-strtab vmbtf)))
    (loop for id = type-id then (getf rec :size)
          for rec = (when (and id (< id (length types))) (aref types id))
          while rec
          for kind = (getf rec :kind)
          do (cl:case kind
               ((#.+btf-kind-typedef+ #.+btf-kind-volatile+
                 #.+btf-kind-const+ #.+btf-kind-restrict+)
                nil)  ; follow the chain
               (#.+btf-kind-ptr+
                (return (values 'u64 8 "ptr")))
               (#.+btf-kind-int+
                (let ((size (getf rec :size))
                      (name (btf-string strtab (getf rec :name-off))))
                  (return (values
                           (cl:case size (1 'u8) (2 'u16) (4 'u32) (8 'u64) (t 'u64))
                           size name))))
               (#.+btf-kind-enum+
                (let ((size (getf rec :size)))
                  (return (values
                           (cl:case size (1 'u8) (2 'u16) (4 'u32) (8 'u64) (t 'u32))
                           size "enum"))))
               (#.+btf-kind-array+
                ;; For now, treat as opaque bytes
                (return (values nil (getf rec :size) "array")))
               (#.+btf-kind-struct+ #.+btf-kind-union+
                (let ((name (btf-string strtab (getf rec :name-off))))
                  (return (values nil (getf rec :size) name))))
               (t (return (values 'u64 8 "unknown")))))))

(defun btf-struct-size (vmbtf struct-type-id)
  "Return the byte size of the struct (or union) with the given BTF
   type id, or NIL when the id doesn't name a struct/union."
  (let* ((types (vmlinux-btf-types vmbtf))
         (rec   (aref types struct-type-id))
         (kind  (getf rec :kind)))
    (when (or (= kind +btf-kind-struct+) (= kind +btf-kind-union+))
      (getf rec :size))))

(defun btf-struct-fields (vmbtf struct-type-id)
  "Extract fields from a BTF struct, recursively flattening anonymous
   struct/union members. Returns list of (name type offset size
   resolved-name type-id). The 6th value (type-id) is the raw BTF
   type-id of the field's type — useful for walking into named
   anonymous unions (e.g. `struct in6_addr::in6_u'), whose resolved
   name is empty and so can't be looked up by name."
  (let* ((types (vmlinux-btf-types vmbtf))
         (strtab (vmlinux-btf-strtab vmbtf))
         (type-data (vmlinux-btf-type-data vmbtf)))
    (labels ((collect-fields (tid base-offset)
               "Collect fields from struct/union at TID, adding BASE-OFFSET
                to each field's byte offset. Recurses into anonymous members."
               (let* ((rec (aref types tid))
                      (data-off (getf rec :data-off))
                      (vlen (getf rec :vlen))
                      (fields '()))
                 (dotimes (i vlen)
                   (let* ((moff (+ data-off (* i 12)))
                          (name-off (whistler/binary:u32 type-data moff))
                          (member-type-id (whistler/binary:u32 type-data (+ moff 4)))
                          (bit-offset (whistler/binary:u32 type-data (+ moff 8)))
                          (byte-offset (+ base-offset (ash bit-offset -3)))
                          (fname (btf-string strtab name-off)))
                     (if (plusp (length fname))
                         ;; Named field: resolve type and collect
                         (multiple-value-bind (bpf-type size resolved-name)
                             (btf-resolve-type vmbtf member-type-id)
                           (push (list fname bpf-type byte-offset size
                                       resolved-name member-type-id)
                                 fields))
                         ;; Anonymous member: recurse into it if struct/union
                         (let ((member-rec (when (< member-type-id (length types))
                                             (aref types member-type-id))))
                           (when (and member-rec
                                      (member (getf member-rec :kind)
                                              (list +btf-kind-struct+ +btf-kind-union+)))
                             (setf fields
                                   (nconc (collect-fields member-type-id byte-offset)
                                          fields)))))))
                 (nreverse fields))))
      (collect-fields struct-type-id 0))))

;;; ========== Context struct BTF lookup ==========

(defun btf-resolve-array (vmbtf type-id)
  "Resolve a BTF array type. Returns (values elem-bpf-type nelems
   elem-size) or NIL when TYPE-ID is not an array kind."
  (let* ((types (vmlinux-btf-types vmbtf))
         (type-data (vmlinux-btf-type-data vmbtf))
         (rec (when (and type-id (< type-id (length types)))
                (aref types type-id))))
    (when (and rec (= (getf rec :kind) +btf-kind-array+))
      (let* ((data-off (getf rec :data-off))
             (elem-type-id (whistler/binary:u32 type-data data-off))
             (nelems (whistler/binary:u32 type-data (+ data-off 8))))
        (multiple-value-bind (bpf-type size name)
            (btf-resolve-type vmbtf elem-type-id)
          (declare (ignore name))
          (when bpf-type
            (values bpf-type nelems size)))))))

(defun btf-type-name (vmbtf type-id)
  "Return the string name of the BTF type with the given TYPE-ID
   (e.g. \"vfsmount\" for a struct, \"u64\" for an int), or NIL if
   anonymous, out of range, or vmbtf has no record for the id.
   Skips typedef / const / volatile / restrict wrappers so a
   `const struct qstr' field still resolves to \"qstr\"."
  (let* ((types  (vmlinux-btf-types vmbtf))
         (strtab (vmlinux-btf-strtab vmbtf)))
    (multiple-value-bind (raw-id _kind) (btf-member-raw-type-id vmbtf type-id)
      (declare (ignore _kind))
      (let ((id (or raw-id type-id)))
        (when (and id (>= id 0) (< id (length types)))
          (let ((rec (aref types id)))
            (when rec
              (let ((name (btf-string strtab (getf rec :name-off))))
                (when (and name (plusp (length name)))
                  name)))))))))

(defun btf-ptr-target-type-id (vmbtf type-id)
  "If TYPE-ID resolves through typedefs to a BTF pointer kind, return
   the pointed-to type-id (also resolved past typedefs to its
   underlying struct/union/etc.). Otherwise NIL."
  (multiple-value-bind (raw-id raw-kind) (btf-member-raw-type-id vmbtf type-id)
    (declare (ignore raw-id))
    (when (eql raw-kind +btf-kind-ptr+)
      (let* ((types (vmlinux-btf-types vmbtf))
             (loop-id type-id))
        ;; Walk typedef chain to the actual pointer rec, grab :size.
        (loop for rec = (aref types loop-id)
              while rec
              for kind = (getf rec :kind)
              do (cond
                   ((member kind (list +btf-kind-typedef+ +btf-kind-volatile+
                                       +btf-kind-const+ +btf-kind-restrict+))
                    (setf loop-id (getf rec :size)))
                   ((eql kind +btf-kind-ptr+)
                    (return
                      (multiple-value-bind (resolved-id _kind)
                          (btf-member-raw-type-id vmbtf (getf rec :size))
                        (declare (ignore _kind))
                        resolved-id)))
                   (t (return nil))))))))

(defun btf-member-raw-type-id (vmbtf member-type-id)
  "Follow typedef/const/volatile/restrict chain without collapsing to a scalar.
   Returns the underlying type-id (struct, array, int, ptr, etc.)."
  (let ((types (vmlinux-btf-types vmbtf)))
    (loop for id = member-type-id then (getf rec :size)
          for rec = (when (and id (< id (length types))) (aref types id))
          while rec
          for kind = (getf rec :kind)
          unless (member kind (list +btf-kind-typedef+ +btf-kind-volatile+
                                    +btf-kind-const+ +btf-kind-restrict+))
            return (values id kind))))

(defun btf-ctx-struct-fields (vmbtf struct-name)
  "Look up a context struct in BTF and return fields in *ctx-struct-fields* format:
   ((field-name type offset) ...) where type is u8/u16/u32/u64, (:array elem-type count),
   or :ptr. Recursively flattens anonymous struct/union members.
   Returns NIL if the struct is not found."
  (multiple-value-bind (type-id rec) (btf-find-struct vmbtf struct-name)
    (declare (ignore rec))
    (when type-id
      (let* ((types (vmlinux-btf-types vmbtf))
             (strtab (vmlinux-btf-strtab vmbtf))
             (type-data (vmlinux-btf-type-data vmbtf)))
        (labels ((collect (tid base-offset)
                   (let* ((srec (aref types tid))
                          (data-off (getf srec :data-off))
                          (vlen (getf srec :vlen))
                          (fields '()))
                     (dotimes (i vlen)
                       (let* ((moff (+ data-off (* i 12)))
                              (name-off (whistler/binary:u32 type-data moff))
                              (member-type-id (whistler/binary:u32 type-data (+ moff 4)))
                              (bit-offset (whistler/binary:u32 type-data (+ moff 8)))
                              (byte-offset (+ base-offset (ash bit-offset -3)))
                              (fname (btf-string strtab name-off)))
                         (if (plusp (length fname))
                             ;; Named field
                             (let ((lisp-name (intern (string-upcase (substitute #\- #\_ fname))
                                                      (find-package '#:whistler))))
                               (multiple-value-bind (raw-id raw-kind)
                                   (btf-member-raw-type-id vmbtf member-type-id)
                                 (cond
                                   ;; Array field
                                   ((= raw-kind +btf-kind-array+)
                                    (multiple-value-bind (elem-type nelems)
                                        (btf-resolve-array vmbtf raw-id)
                                      (when elem-type
                                        (push (list lisp-name (list :array elem-type nelems)
                                                    byte-offset)
                                              fields))))
                                   ;; Pointer field
                                   ((= raw-kind +btf-kind-ptr+)
                                    (push (list lisp-name :ptr byte-offset) fields))
                                   ;; Scalar (int, enum)
                                   (t
                                    (multiple-value-bind (bpf-type size name)
                                        (btf-resolve-type vmbtf member-type-id)
                                      (declare (ignore size name))
                                      (when bpf-type
                                        (push (list lisp-name bpf-type byte-offset)
                                              fields)))))))
                             ;; Anonymous struct/union: recurse
                             (multiple-value-bind (raw-id raw-kind)
                                 (btf-member-raw-type-id vmbtf member-type-id)
                               (declare (ignore raw-id))
                               (when (member raw-kind
                                             (list +btf-kind-struct+ +btf-kind-union+))
                                 (setf fields
                                       (nconc (collect member-type-id byte-offset)
                                              fields)))))))
                     (nreverse fields))))
          (collect type-id 0))))))

;;; ========== Typed pointer support ==========

(defmacro typed-ptr (struct-type expr)
  "Compile-time struct pointer tag. Erased before lowering — zero cost.
   Accessor macros check this tag and propagate it for embedded structs."
  (declare (ignore struct-type))
  expr)

(defun strip-typed-ptr (form)
  "If FORM is (typed-ptr TYPE EXPR), return EXPR. Otherwise return FORM."
  (if (and (consp form) (eq (car form) 'typed-ptr))
      (third form)
      form))

(defun check-struct-ptr-type (expected-struct ptr-form accessor-name)
  "At macroexpand time, verify a typed-ptr tag matches the expected struct.
   Bare (untagged) pointers pass through unchecked for backward compatibility."
  (when (and (consp ptr-form) (eq (car ptr-form) 'typed-ptr))
    (let ((actual-struct (second ptr-form)))
      (unless (eq actual-struct expected-struct)
        (whistler-error
         :what (format nil "~a expects a ~a pointer, got ~a"
                       accessor-name expected-struct actual-struct)
         :hint (format nil "use (as-~(~a~) ptr) to cast if intentional"
                       expected-struct))))))

;;; ========== The macro ==========

(defvar *vmlinux-btf-cache* nil
  "Cached vmlinux BTF parse, shared across macro expansions.")

(defvar *vmlinux-btf-path* nil
  "When set, override the default /sys/kernel/btf/vmlinux path for BTF lookup.
   Use this for cross-compilation or CI environments without a running kernel.")

(defun ensure-vmlinux-btf ()
  (or *vmlinux-btf-cache*
      (setf *vmlinux-btf-cache*
            (read-vmlinux-btf
             (or *vmlinux-btf-path* "/sys/kernel/btf/vmlinux")))))

(defvar *kernel-helper-table* :unread
  "The running kernel's helpers, from btf-helper-table: NIL when it has no
   readable BTF, :UNREAD until first asked for.")

(defun reset-vmlinux-btf-cache ()
  "Drop any cached parse of /sys/kernel/btf/vmlinux so the next
   import-kernel-struct (or context-field) expansion re-reads the running
   kernel's BTF. Call this when reusing a saved SBCL image on a host with a
   different kernel than the build host."
  (setf *vmlinux-btf-cache* nil
        *kernel-helper-table* :unread)
  (values))

;; Reset the cache automatically on every image restart so a Lisp image saved
;; on one kernel reads the target host's BTF on startup. Also trim the cache
;; before save to keep image size small.
(pushnew 'reset-vmlinux-btf-cache sb-ext:*init-hooks*)
(pushnew 'reset-vmlinux-btf-cache sb-ext:*save-hooks*)

;;; Install BTF resolver for context field lookup.
;;; Returns nil (triggering static table fallback) when BTF is unavailable.
(setf whistler/compiler:*ctx-btf-resolver*
      (let ((btf-cache nil)
            (btf-tried nil))
        (lambda (struct-name)
          (unless btf-tried
            (setf btf-tried t)
            (let ((path (or *vmlinux-btf-path* "/sys/kernel/btf/vmlinux")))
              (when (probe-file path)
                (setf btf-cache (ensure-vmlinux-btf)))))
          (when btf-cache
            (btf-ctx-struct-fields btf-cache struct-name)))))

;;; Install the BTF resolver for helper lookup. Returns nil (leaving
;;; only the curated tables) when BTF is missing or won't parse: this
;;; runs while loading Whistler and for every form head it expands, so
;;; it must never signal.
(setf whistler/compiler:*helper-btf-resolver*
      (lambda ()
        (when (eq *kernel-helper-table* :unread)
          (setf *kernel-helper-table*
                (ignore-errors
                  (when (probe-file (or *vmlinux-btf-path* "/sys/kernel/btf/vmlinux"))
                    (btf-helper-table (ensure-vmlinux-btf))))))
        *kernel-helper-table*))

;;; Give each kernel helper a Lisp function carrying its BTF argument
;;; names, so the editor shows (setsockopt sk level optname optval optlen).
;;; The stubs only document: helpers run in the kernel, not in Lisp. A
;;; name that is already a function or macro, or that comes from CL
;;; (bpf_loop → LOOP), keeps its definition.
(defun install-helper-stubs ()
  (let ((table (funcall whistler/compiler:*helper-btf-resolver*)))
    (when table
      (maphash
       (lambda (name entry)
         (destructuring-bind (id . args) entry
           (multiple-value-bind (sym status) (find-symbol name '#:whistler)
             (unless (or (eq status :inherited) (and sym (fboundp sym)))
               (let* ((sym    (or sym (intern name '#:whistler)))
                      (params (if (listp args)
                                  (mapcar (lambda (a) (intern (string-upcase a) '#:whistler))
                                          args)
                                  '(&rest args)))
                      (kernel (format nil "bpf_~a" (substitute #\_ #\- (string-downcase name)))))
                 (setf (fdefinition sym)
                       (compile nil
                                `(lambda ,params
                                   (declare (ignore ,@(remove '&rest params)))
                                   (error "~a is BPF helper ~a (id ~d); call it inside defprog"
                                          ',sym ,kernel ,id))))
                 (setf (documentation sym 'function)
                       (format nil "BPF helper ~a (id ~d), from the running kernel's BTF."
                               kernel id)))))))
       table))))

(install-helper-stubs)

(defmacro import-kernel-struct (struct-name &rest field-names)
  "Import a kernel struct from vmlinux BTF at macroexpand time.
   For scalar/pointer fields, generates kernel-load accessors.
   For all fields (including embedded structs), generates offset constants.
   FIELD-NAMES optionally restricts which fields to import.

   Example:
     (import-kernel-struct msghdr msg_name msg_iter)

   Generates: (msghdr-msg-name ptr)  → (kernel-load u64 ptr OFFSET)  ; pointer field
              (msghdr-msg-iter ptr)  → (+ ptr OFFSET)                ; embedded struct"
  (let* ((vmbtf (ensure-vmlinux-btf))
         (c-name (substitute #\_ #\- (string-downcase (symbol-name struct-name)))))
    (multiple-value-bind (type-id rec) (btf-find-struct vmbtf c-name)
      (unless type-id
        (whistler-error
         :what (format nil "kernel struct not found in vmlinux BTF: ~a" c-name)
         :expected "a struct defined in /sys/kernel/btf/vmlinux"))
      (let* ((all-fields (btf-struct-fields vmbtf type-id))
             (fields (if field-names
                         (loop for fname in field-names
                               for c-fname = (substitute #\_ #\-
                                               (string-downcase (symbol-name fname)))
                               for field = (find c-fname all-fields
                                                 :key #'first :test #'string=)
                               when field collect field
                               else do (whistler-error
                                        :what (format nil "field ~a not found in ~a"
                                                      fname c-name)
                                        :expected (format nil "known fields: ~{~a~^, ~}"
                                                          (mapcar #'first
                                                                  (subseq all-fields 0
                                                                          (min 20 (length all-fields)))))))
                         all-fields))
             (forms '())
             (lisp-struct-name (intern (string-upcase
                                        (substitute #\- #\_ c-name))
                                       (symbol-package struct-name))))
        ;; Generate as-STRUCT cast macro
        (let ((cast-name (intern (format nil "AS-~a" (symbol-name lisp-struct-name))
                                 (symbol-package struct-name))))
          (push `(defmacro ,cast-name (ptr)
                   (list 'typed-ptr ',lisp-struct-name ptr))
                forms))
        ;; Generate accessors with type checking
        (dolist (field fields)
          (destructuring-bind (c-fname bpf-type byte-offset size resolved-name
                               type-id)
              field
            (declare (ignore size type-id))
            (let* ((lisp-fname (substitute #\- #\_ c-fname))
                   (accessor (intern (format nil "~a-~a"
                                            (symbol-name lisp-struct-name)
                                            (string-upcase lisp-fname))
                                     (symbol-package struct-name))))
              (if bpf-type
                  ;; Scalar/pointer: check type, strip tag, kernel-load
                  (push `(defmacro ,accessor (ptr)
                           (check-struct-ptr-type ',lisp-struct-name ptr ',accessor)
                           (list 'kernel-load ',bpf-type (strip-typed-ptr ptr)
                                 ,byte-offset))
                        forms)
                  ;; Embedded struct: check type, strip tag, return typed address
                  (let ((embedded-name
                          (when (and resolved-name (plusp (length resolved-name)))
                            (intern (string-upcase (substitute #\- #\_ resolved-name))
                                    (symbol-package struct-name)))))
                    (if embedded-name
                        (push `(defmacro ,accessor (ptr)
                                 (check-struct-ptr-type ',lisp-struct-name ptr ',accessor)
                                 (list 'typed-ptr ',embedded-name
                                       (list '+ (strip-typed-ptr ptr) ,byte-offset)))
                              forms)
                        (push `(defmacro ,accessor (ptr)
                                 (check-struct-ptr-type ',lisp-struct-name ptr ',accessor)
                                 (list '+ (strip-typed-ptr ptr) ,byte-offset))
                              forms)))))))
        ;; Generate sizeof constant
        (let ((sizeof-name (intern (format nil "+~a-SIZE+"
                                          (symbol-name lisp-struct-name))
                                   (symbol-package struct-name))))
          (push `(cl:defconstant ,sizeof-name ,(getf rec :size)) forms))
        `(progn ,@(nreverse forms))))))
