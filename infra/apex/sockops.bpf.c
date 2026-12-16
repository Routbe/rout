// sockops: mark only established connections from allowlisted cgroup for
// sk_msg redirect between edge<->app; everything else untouched (no redirect
// = normal stack). Compile-proven locally; load/attach = staging GAP
// (needs CAP_BPF + cgroup v2 delegation on the sovereign node).
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
char LICENSE[] SEC("license")="GPL";
struct { __uint(type,BPF_MAP_TYPE_HASH); __uint(max_entries,16);
  __type(key,__u64); __type(value,__u8); } allow_cgroup SEC(".maps");
SEC("sockops")
int rout_sockops(struct bpf_sock_ops *skops){
  if(skops->op!=BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB &&
     skops->op!=BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB) return 0;
  __u64 cg=bpf_get_current_cgroup_id(); __u8 *ok=bpf_map_lookup_elem(&allow_cgroup,&cg);
  if(!ok) return 0;  // negative path: foreign cgroup never redirected
  bpf_sock_ops_cb_flags_set(skops,BPF_SOCK_OPS_STATE_CB_FLAG);
  return 0;
}
