package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mustra-dev/mustra/internal/deploy"
	"github.com/mustra-dev/mustra/internal/proto"
	bolt "go.etcd.io/bbolt"
)

var deployBucket = []byte("deploy_jobs")

type deployState struct {
	ExecutionUser        string          `json:"execution_user,omitempty"`
	DownloadDeadline     time.Time       `json:"download_deadline,omitempty"`
	VerificationDeadline time.Time       `json:"verification_deadline,omitempty"`
	Workspace            string          `json:"workspace,omitempty"`
	Job                  proto.DeployJob `json:"job"`
	Status               string          `json:"status"`
	Done                 map[string]bool `json:"done"`
	Branches             map[string]bool `json:"branches"`
	ActiveStep           string          `json:"active_step,omitempty"`
	Cancel               bool            `json:"cancel"`
	RebootAt             uint64          `json:"reboot_at,omitempty"`
	RebootFrom           bootMark        `json:"reboot_from,omitzero"`
	Updated              time.Time       `json:"updated"`
	// Begun is set once a step has been started: from then on the job only
	// expires while it waits.
	Begun bool `json:"begun,omitempty"`
	// Waiting is the wait last reported, and WaitingAt when: a waiting job is
	// tried again every few seconds.
	Waiting   string    `json:"waiting,omitempty"`
	WaitingAt time.Time `json:"waiting_at,omitempty"`
}

func (s *Store) acceptDeploy(j proto.DeployJob) error {
	if j.ID == "" || len(j.Packages) == 0 {
		return fmt.Errorf("empty deployment")
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b, e := tx.CreateBucketIfNotExists(deployBucket)
		if e != nil {
			return e
		}
		if b.Get([]byte(j.ID)) != nil {
			return nil
		}
		j.ExpiresAt = localExpiry(j, time.Now())
		st := deployState{Job: j, Status: "queued", Done: map[string]bool{}, Branches: map[string]bool{}, Updated: time.Now()}
		raw, e := json.Marshal(st)
		if e != nil {
			return e
		}
		return b.Put([]byte(j.ID), raw)
	})
}

// clockOff is how far this endpoint's clock has to be ahead of the server's
// before a job's expiry is moved for it. A job spends seconds on its way.
const clockOff = time.Minute

// localExpiry is when the job expires by this endpoint's clock. With one that
// was hours ahead every job had expired on arrival. It is never moved earlier:
// on a clock that is behind, a job only gets longer.
func localExpiry(j proto.DeployJob, now time.Time) time.Time {
	if ahead := now.Sub(j.SentAt); !j.ExpiresAt.IsZero() && !j.SentAt.IsZero() && ahead > clockOff {
		return j.ExpiresAt.Add(ahead)
	}
	return j.ExpiresAt
}

func (s *Store) saveDeploy(st *deployState) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b, e := tx.CreateBucketIfNotExists(deployBucket)
		if e != nil {
			return e
		}
		var old deployState
		if raw := b.Get([]byte(st.Job.ID)); raw != nil {
			if e = json.Unmarshal(raw, &old); e != nil {
				return e
			}
			st.Cancel = st.Cancel || old.Cancel
		}
		st.Updated = time.Now()
		raw, e := json.Marshal(st)
		if e != nil {
			return e
		}
		return b.Put([]byte(st.Job.ID), raw)
	})
}
func (s *Store) cancelDeploy(id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(deployBucket)
		if b == nil || b.Get([]byte(id)) == nil {
			return errors.New(proto.UnknownDeployRefusal)
		}
		var st deployState
		if e := json.Unmarshal(b.Get([]byte(id)), &st); e != nil {
			return e
		}
		st.Cancel = true
		raw, e := json.Marshal(st)
		if e != nil {
			return e
		}
		return b.Put([]byte(id), raw)
	})
}

// dropDeploys forgets every stored deployment and says how many there were.
func (s *Store) dropDeploys() (int, error) {
	n := 0
	e := s.db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket(deployBucket) == nil {
			return nil
		}
		n = tx.Bucket(deployBucket).Stats().KeyN
		return tx.DeleteBucket(deployBucket)
	})
	return n, e
}

// deployJobsKept is how long a finished job is remembered, so that one the
// server sends again is not run again. It gives a job up long before that.
const deployJobsKept = 90 * 24 * time.Hour

// pruneDeploys forgets the jobs that finished longer ago than deployJobsKept.
// All of them are read every few seconds, and a script that runs every hour
// adds thousands in a year.
func (s *Store) pruneDeploys(now time.Time) error {
	var old [][]byte
	e := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(deployBucket)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var st deployState
			if json.Unmarshal(v, &st) == nil && deploy.Terminal(st.Status) && now.Sub(st.Updated) > deployJobsKept {
				old = append(old, slices.Clone(k))
			}
			return nil
		})
	})
	if e != nil || len(old) == 0 {
		return e
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		for _, k := range old {
			if e := tx.Bucket(deployBucket).Delete(k); e != nil {
				return e
			}
		}
		return nil
	})
}

func (s *Store) deployStates() ([]deployState, error) {
	out := []deployState{}
	e := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(deployBucket)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var st deployState
			if e := json.Unmarshal(v, &st); e != nil {
				return e
			}
			if !deploy.Terminal(st.Status) {
				out = append(out, st)
			}
			return nil
		})
	})
	return out, e
}

func (s *Store) saveDeploySettings(settings proto.DeploySettings) error {
	raw, e := json.Marshal(settings)
	if e != nil {
		return e
	}
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(metaBucket).Put([]byte("deploy_settings"), raw) })
}
func (s *Store) loadDeploySettings() (settings *proto.DeploySettings, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(metaBucket).Get([]byte("deploy_settings"))
		if raw == nil {
			return nil
		}
		return json.Unmarshal(raw, &settings)
	})
	return
}
