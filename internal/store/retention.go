package store

import (
	"context"
	"fmt"
	"time"
)

// PruneDeviceReplacements deletes replacement jobs that finished before a
// time. A job still running is kept whatever its age.
func (s *Store) PruneDeviceReplacements(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM device_replacements WHERE finished_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("prune device replacements: %w", err)
	}
	return tag.RowsAffected(), nil
}

// PruneProvisioningInstalls deletes install records nothing has touched
// since a time, except each machine's newest: it says how the machine was
// last installed.
func (s *Store) PruneProvisioningInstalls(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM provisioning_installs i WHERE i.updated_at < $1
		AND EXISTS (SELECT 1 FROM provisioning_installs n WHERE n.machine_id = i.machine_id
			AND (n.created_at, n.id) > (i.created_at, i.id))`, before)
	if err != nil {
		return 0, fmt.Errorf("prune provisioning installs: %w", err)
	}
	return tag.RowsAffected(), nil
}

// PruneNetworkSurveyDevices deletes devices last seen before a time that
// their survey has looked for since and not found: one of its runs that
// started later ran to its end. A survey that is paused, or whose runs fail,
// says nothing about its devices, so they stay. Those of a deleted survey go
// by age alone, as nothing will look for them again. One somebody labelled or
// ignored stays: the row is the only place that choice is kept.
func (s *Store) PruneNetworkSurveyDevices(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM network_survey_devices d WHERE d.last_seen < $1 AND d.label = '' AND NOT d.ignored
		AND (NOT EXISTS (SELECT 1 FROM network_surveys n WHERE n.id = d.survey_id)
			OR EXISTS (SELECT 1 FROM network_survey_runs r WHERE r.survey_id = d.survey_id
				AND r.status = 'succeeded' AND r.started_at > d.last_seen))`, before)
	if err != nil {
		return 0, fmt.Errorf("prune survey devices: %w", err)
	}
	return tag.RowsAffected(), nil
}
