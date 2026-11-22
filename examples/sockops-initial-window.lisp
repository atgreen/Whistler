;;; sockops-initial-window.lisp — Raise TCP's initial congestion window
;;;
;;; A sockops program sees TCP events for every socket in a cgroup. When an
;;; outbound connection is established, this one sets the initial window to
;;; +init-cwnd+ segments with bpf_setsockopt(SOL_TCP, TCP_BPF_IW) and counts
;;; the connections, and how many setsockopt calls failed.
;;;
;;; Usage (needs CAP_BPF and CAP_NET_ADMIN):
;;;   sbcl --load examples/sockops-initial-window.lisp [CGROUP-PATH]
;;; CGROUP-PATH defaults to /sys/fs/cgroup, which covers every process.

(require :asdf)
(asdf:load-system "whistler/loader")

(use-package :whistler/loader)

(defconstant +init-cwnd+ 20)

(defparameter *cgroup*
  (or (second sb-ext:*posix-argv*) "/sys/fs/cgroup"))

(with-bpf-session ()
  ;; key 0: connections seen; key 1: setsockopt failures
  (bpf:map stats :type :array :key-size 4 :value-size 8 :max-entries 2)

  (bpf:prog set-iw (:type :sock-ops :license "GPL")
    (when (= (ctx op) BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB)
      (let ((iw +init-cwnd+))
        (declare (type u32 iw))
        (incf (getmap stats 0))
        (when (/= 0 (setsockopt (ctx-ptr) SOL_TCP TCP_BPF_IW (stack-addr iw) 4))
          (incf (getmap stats 1)))))
    1)

  (bpf:attach set-iw *cgroup*)
  (format t "Initial window ~d on new connections in ~a...~%" +init-cwnd+ *cgroup*)
  (loop repeat 10
        do (sleep 1)
           (format t "  connections: ~d  setsockopt failures: ~d~%"
                   (or (bpf:map-ref stats 0) 0)
                   (or (bpf:map-ref stats 1) 0))))
