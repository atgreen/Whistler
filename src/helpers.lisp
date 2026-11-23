;;; -*- Mode: Lisp -*-
;;;
;;; Copyright (c) 2026 Anthony Green <green@moxielogic.com>
;;;
;;; SPDX-License-Identifier: MIT

(in-package #:whistler)

;;; The whistler/helpers package
;;;
;;; One exported function per BPF helper, so an editor shows a helper's
;;; arguments: typing (setsockopt shows (setsockopt bpf-socket level optname
;;; optval optlen), and its documentation is the C prototype. The functions
;;; only document; helpers run in the kernel, and the compiler recognizes a
;;; helper call by name in any package. whistler-user uses this package;
;;; other packages can add it to their :use list.
;;;
;;; Helpers come from *uapi-helpers*, and from the running kernel's BTF for
;;; any newer than that table. A name that is already visible in
;;; whistler-user as some other symbol is left out, so using this package
;;; never conflicts: bpf_loop's LOOP stays CL's.

(defun helper-stub-lambda-list (args)
  "A stub's lambda list: ARGS interned in whistler/helpers, or &rest when
   only the helper's ID is known."
  (if (listp args)
      (loop for arg in args
            collect (intern (string-upcase arg) '#:whistler/helpers))
      (list '&rest (intern "ARGS" '#:whistler/helpers))))

(defun install-helper-stub (name)
  "Define and export the whistler/helpers stub for helper NAME."
  (let* ((sym (intern name '#:whistler/helpers))
         (id (whistler/compiler:helper-id name))
         (kernel (format nil "bpf_~a" (substitute #\_ #\- (string-downcase name))))
         (args (whistler/compiler:helper-arg-names name))
         (variadic (multiple-value-bind (min max) (whistler/compiler:helper-arity name)
                     (and min (/= min max))))
         (params (append (helper-stub-lambda-list args)
                         (when variadic
                           (list '&rest (intern "MORE" '#:whistler/helpers))))))
    (setf (fdefinition sym)
          (compile nil `(lambda ,params
                          (declare (ignore ,@(remove '&rest params)))
                          (error "~a is BPF helper ~a (id ~d): call it inside defprog"
                                 ',sym ,kernel ,id))))
    (setf (documentation sym 'function)
          (format nil "~a~%~%BPF helper ~d. Helpers run in the kernel: call this inside defprog."
                  (or (whistler/compiler:helper-prototype name) kernel) id))
    (export sym '#:whistler/helpers)))

(defun install-helper-stubs ()
  (let ((names (mapcar #'car whistler/compiler:*uapi-helpers*))
        (kernel (funcall whistler/compiler:*helper-btf-resolver*))
        (user (find-package '#:whistler-user))
        (helpers (find-package '#:whistler/helpers)))
    (when kernel
      (maphash (lambda (name entry)
                 (declare (ignore entry))
                 (pushnew name names :test #'string=))
               kernel))
    (dolist (name names)
      (let ((visible (find-symbol name user)))
        (unless (and visible (not (eq (symbol-package visible) helpers)))
          (install-helper-stub name))))))

(install-helper-stubs)
