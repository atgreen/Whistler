;;; packages.lisp — Package definition for whistler/loader
;;;
;;; SPDX-License-Identifier: MIT

(eval-when (:compile-toplevel :load-toplevel :execute)
  (require :sb-posix))

(defpackage #:whistler/loader
  (:use #:cl #:whistler/binary)
  (:export
   ;; Top-level
   #:with-bpf-session #:*bpf-session* #:bpf-session-maps #:bpf-session-progs
   #:bpf-session-map #:bpf-session-prog
   #:encode-int-key #:decode-int-value
   #:with-bpf-object #:open-bpf-object #:load-bpf-object #:close-bpf-object
   #:pin-bpf-object #:open-pinned-object
   #:*loader-verbose*
   ;; Accessors
   #:bpf-object-map #:bpf-object-prog #:prog-info-fd #:prog-info-name
   #:prog-test-run
   ;; Map operations
   #:map-lookup #:map-lookup-int #:map-update #:map-update-int
   #:map-lookup-struct #:map-lookup-struct-int
   #:map-update-struct #:map-update-struct-int
   #:map-delete #:map-delete-int #:map-delete-struct
   #:map-get-next-key #:map-get-next-key-int #:map-get-next-key-struct
   #:map-info-fd #:map-info-name
   ;; Attachment
   #:attach-kprobe #:attach-uprobe #:attach-tracepoint #:attach-xdp #:attach-tc
   #:attach-tcx
   #:attach-cgroup #:attach-lsm #:attach-fentry #:attach-kprobe-multi
   #:attach-sk-lookup #:detach
   #:attach-obj-kprobe #:attach-obj-uprobe #:attach-obj-cgroup
   #:attach-obj-xdp #:attach-obj-tc
   ;; Cgroup constants
   #:+bpf-cgroup-inet-ingress+ #:+bpf-cgroup-inet-egress+
   #:+bpf-cgroup-inet-sock-create+ #:+bpf-cgroup-inet-sock-release+
   #:+bpf-cgroup-sock-ops+
   #:+bpf-cgroup-inet4-bind+ #:+bpf-cgroup-inet6-bind+
   #:+bpf-cgroup-inet4-post-bind+ #:+bpf-cgroup-inet6-post-bind+
   #:+bpf-cgroup-inet4-connect+ #:+bpf-cgroup-inet6-connect+
   #:+bpf-cgroup-udp4-sendmsg+ #:+bpf-cgroup-udp6-sendmsg+
   ;; Program type constants
   #:+bpf-prog-type-cgroup-skb+ #:+bpf-prog-type-cgroup-sock+
   #:+bpf-prog-type-cgroup-sock-addr+ #:+bpf-prog-type-lsm+
   #:+bpf-prog-type-sock-ops+
   ;; Ring buffer
   #:open-ring-consumer #:ring-poll #:ring-consume #:close-ring-consumer
   #:open-decoding-ring-consumer #:with-decoding-ring-consumer
   ;; Conditions
   #:bpf-error #:bpf-program-load-error #:bpf-verifier-error
   #:bpf-program-load-error-initial-error #:bpf-program-load-error-log
   #:bpf-program-load-error-attempt-errors
   #:bpf-program-load-error-log-buf-size))

;;; whistler-user is defined with the compiler, which can't name the
;;; loader, so the loader adds itself when it loads. A helper stub that
;;; shares a name with a loader export gives way to it.
(eval-when (:compile-toplevel :load-toplevel :execute)
  (let ((user (find-package '#:whistler-user))
        (helpers (find-package '#:whistler/helpers)))
    (do-external-symbols (sym '#:whistler/loader)
      (let ((visible (find-symbol (symbol-name sym) user)))
        (when (and visible (not (eq visible sym))
                   (eq (symbol-package visible) helpers))
          (shadowing-import sym user))))
    (use-package '#:whistler/loader user)))
