package r2000exectopod

import (
	"testing"

	"github.com/kubescape/rulelibrary/pkg/common"
)

func exec(pod, username string) common.AdmissionEvent {
	return common.AdmissionEvent{Kind: "PodExecOptions", Name: pod, Namespace: "ci", Operation: "CONNECT",
		Resource: "pods", Subresource: "exec", Username: username,
		Object: common.JSONObject(`{"kind":"PodExecOptions","apiVersion":"v1","container":"job","command":["sh"]}`)}
}

func TestR2000ExecToPod(t *testing.T) {
	spec, err := common.LoadRuleFromYAML("exec-to-pod.yaml")
	if err != nil {
		t.Fatalf("load rule: %v", err)
	}
	rule := spec.Rules[0]
	if err := common.CheckAdmissionPrefilterConstraints(rule); err != nil {
		t.Fatal(err)
	}

	portForward := exec("job-1", "alice")
	portForward.Kind, portForward.Subresource = "PodPortForwardOptions", "portforward"

	cases := []struct {
		name    string
		event   common.AdmissionEvent
		want    bool
		wantMsg string
		wantUID string
	}{
		{"exec by a person", exec("job-1", "alice"), true,
			"Exec to pod: job-1 in namespace ci by alice", "ci/job-1/alice"},
		{"exec by a service account into the same pod", exec("job-1", "system:serviceaccount:ci:runner"), true,
			"Exec to pod: job-1 in namespace ci by system:serviceaccount:ci:runner", "ci/job-1/system:serviceaccount:ci:runner"},
		{"exec by the same person into another pod", exec("job-2", "alice"), true,
			"Exec to pod: job-2 in namespace ci by alice", "ci/job-2/alice"},
		{"no username", exec("job-1", ""), true,
			"Exec to pod: job-1 in namespace ci by ", "ci/job-1/"},
		{"port-forward is R2001", portForward, false, "", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := common.EvaluateAdmissionRule(rule, tc.event)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			if res.Matched != tc.want {
				t.Fatalf("matched=%v want %v", res.Matched, tc.want)
			}
			if res.Message != tc.wantMsg {
				t.Fatalf("message %q want %q", res.Message, tc.wantMsg)
			}
			if res.UniqueID != tc.wantUID {
				t.Fatalf("uniqueId %q want %q", res.UniqueID, tc.wantUID)
			}
		})
	}
}
