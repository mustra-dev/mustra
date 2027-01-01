package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/mdm"
)

// Apple MDM: the server's configuration, enrollment tokens, issued device
// identities, enrolled devices, their command queues and the profile
// library. The protocol itself is internal/mdm.

// MDMConfig is the single row of mdm_config. Sealed fields hold vault
// ciphertext ("vault:<base64>") and are never sent to the console.
type MDMConfig struct {
	Enabled          bool
	Organization     string
	PushCertPEM      string
	PushKeySealed    string
	PushTopic        string
	PushExpiresAt    *time.Time
	PushCSRPEM       string
	PushCSRKeySealed string
	CACertPEM        string
	CAKeySealed      string
	SignCertPEM      string
	SignKeySealed    string
	UpdatedBy        string
	UpdatedAt        time.Time
	// OldCACertPEM is the CA before this one, still trusted, and
	// CARotatedAt when it was replaced. RotateMDMCA and RetireMDMCA change
	// them; SaveMDMConfig leaves them alone.
	OldCACertPEM string
	CARotatedAt  *time.Time
}

const mdmConfigColumns = `enabled, organization, push_cert_pem, push_key_sealed, push_topic, push_expires_at, push_csr_pem,
	push_csr_key_sealed, ca_cert_pem, ca_key_sealed, sign_cert_pem, sign_key_sealed, updated_by, updated_at`

// GetMDMConfig returns the configuration, or a zero one (off) when none
// was ever saved.
func (s *Store) GetMDMConfig(ctx context.Context) (*MDMConfig, error) {
	var c MDMConfig
	err := s.pool.QueryRow(ctx, `SELECT `+mdmConfigColumns+`, old_ca_cert_pem, ca_rotated_at FROM mdm_config WHERE id = 1`).Scan(
		&c.Enabled, &c.Organization, &c.PushCertPEM, &c.PushKeySealed, &c.PushTopic, &c.PushExpiresAt, &c.PushCSRPEM,
		&c.PushCSRKeySealed, &c.CACertPEM, &c.CAKeySealed, &c.SignCertPEM, &c.SignKeySealed, &c.UpdatedBy, &c.UpdatedAt,
		&c.OldCACertPEM, &c.CARotatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return &MDMConfig{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get mdm config: %w", err)
	}
	return &c, nil
}

// SaveMDMConfig writes the configuration. It never replaces an existing CA:
// the caller read the row some time ago, and putting back the CA from then
// over a newer one would lock out every Mac the newer one has issued to.
func (s *Store) SaveMDMConfig(ctx context.Context, c MDMConfig) error {
	tag, err := s.pool.Exec(ctx, `INSERT INTO mdm_config (id, `+mdmConfigColumns+`)
VALUES (1, $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13, now())
ON CONFLICT (id) DO UPDATE SET enabled = $1, organization = $2, push_cert_pem = $3, push_key_sealed = $4, push_topic = $5,
	push_expires_at = $6, push_csr_pem = $7, push_csr_key_sealed = $8, ca_cert_pem = $9, ca_key_sealed = $10,
	sign_cert_pem = $11, sign_key_sealed = $12, updated_by = $13, updated_at = now()
WHERE mdm_config.ca_cert_pem IN ('', $9)`,
		c.Enabled, c.Organization, c.PushCertPEM, c.PushKeySealed, c.PushTopic, c.PushExpiresAt, c.PushCSRPEM,
		c.PushCSRKeySealed, c.CACertPEM, c.CAKeySealed, c.SignCertPEM, c.SignKeySealed, c.UpdatedBy)
	if err != nil {
		return fmt.Errorf("save mdm config: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return errors.New("the MDM CA was changed meanwhile; reload and try again")
	}
	return nil
}

// RotateMDMCA makes newCert the CA identities are issued from and keeps
// oldCert trusted. It reports false when oldCert is no longer the CA in use
// or the one before it has not been retired yet.
func (s *Store) RotateMDMCA(ctx context.Context, oldCert, oldFingerprint, newCert, newKeySealed, by string) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE mdm_config SET old_ca_cert_pem = ca_cert_pem, ca_cert_pem = $2, ca_key_sealed = $3,
	ca_rotated_at = now(), updated_by = $4, updated_at = now() WHERE id = 1 AND ca_cert_pem = $1 AND old_ca_cert_pem = ''`,
		oldCert, newCert, newKeySealed, by)
	if err != nil {
		return false, fmt.Errorf("rotate mdm ca: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	// Identities issued before the CA was recorded can only be from this one.
	if _, err := tx.Exec(ctx, `UPDATE mdm_identities SET ca = $1 WHERE ca = ''`, oldFingerprint); err != nil {
		return false, fmt.Errorf("rotate mdm ca: %w", err)
	}
	return true, tx.Commit(ctx)
}

// MDMCAUse is who still depends on a CA.
type MDMCAUse struct {
	// Macs are the enrolled devices whose identity it issued.
	Macs []MDMDevice
	// Unused counts live identities no Mac has used: an enrollment profile
	// that was downloaded and not installed.
	Unused int
}

// MDMCAUsers lists who still depends on the CA with this fingerprint.
func (s *Store) MDMCAUsers(ctx context.Context, fingerprint string) (*MDMCAUse, error) {
	macs, err := s.queryMDMDevices(ctx, ` WHERE d.enrolled AND i.ca = $1 ORDER BY d.last_seen_at DESC, d.udid`, fingerprint)
	if err != nil {
		return nil, err
	}
	u := MDMCAUse{Macs: macs}
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_identities WHERE ca = $1 AND udid = '' AND revoked_at IS NULL AND not_after > now()`,
		fingerprint).Scan(&u.Unused); err != nil {
		return nil, fmt.Errorf("mdm ca users: %w", err)
	}
	return &u, nil
}

// RetireMDMCA stops trusting the CA before the current one: its identities
// are revoked, and the Macs still using one are no longer enrolled. It does
// so only when exactly expected Macs are cut off by it; otherwise nothing
// changes. It returns how many there are, and whether it was done.
func (s *Store) RetireMDMCA(ctx context.Context, oldCert, fingerprint string, expected int, by string) (int, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE mdm_config SET old_ca_cert_pem = '', updated_by = $2, updated_at = now()
WHERE id = 1 AND old_ca_cert_pem = $1 AND old_ca_cert_pem <> ''`, oldCert, by)
	if err != nil {
		return 0, false, fmt.Errorf("retire mdm ca: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return 0, false, nil
	}
	rows, err := tx.Query(ctx, `UPDATE mdm_devices d SET enrolled = false, push_token = NULL, push_magic = '',
	bootstrap_token_sealed = '', bootstrap_token_at = NULL
FROM mdm_identities i WHERE i.serial = d.identity_serial AND i.ca = $1 AND d.enrolled RETURNING d.udid`, fingerprint)
	if err != nil {
		return 0, false, fmt.Errorf("retire mdm ca: %w", err)
	}
	udids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, false, fmt.Errorf("retire mdm ca: %w", err)
	}
	if len(udids) != expected {
		return len(udids), false, nil
	}
	for _, q := range []string{
		`UPDATE mdm_commands SET state = 'cancelled', finished_at = now(), updated_at = now() WHERE udid = ANY($1) AND state IN ('queued','sent','not_now')`,
		`DELETE FROM mdm_users WHERE udid = ANY($1)`,
		`UPDATE mdm_devices SET ` + mdmForgetDDM + ` WHERE udid = ANY($1)`,
		`UPDATE mdm_os_updates SET ` + mdmEndUpdate + ` WHERE udid = ANY($1) AND ended_at IS NULL`,
	} {
		if _, err := tx.Exec(ctx, q, udids); err != nil {
			return 0, false, fmt.Errorf("retire mdm ca: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_identities SET revoked_at = now() WHERE ca = $1 AND revoked_at IS NULL`, fingerprint); err != nil {
		return 0, false, fmt.Errorf("retire mdm ca: %w", err)
	}
	return len(udids), true, tx.Commit(ctx)
}

// --- enrollment tokens ------------------------------------------------------

// MDMEnrollToken is an enrollment token's record; the token itself is
// shown once and stored only as a hash.
type MDMEnrollToken struct {
	ID        string     `json:"id"`
	Label     string     `json:"label"`
	MaxUses   int        `json:"max_uses"`
	Uses      int        `json:"uses"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
}

func (s *Store) CreateMDMEnrollToken(ctx context.Context, t MDMEnrollToken, hash string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO mdm_enroll_tokens (id, label, token_hash, max_uses, expires_at, created_by)
VALUES ($1,$2,$3,$4,$5,$6)`, t.ID, t.Label, hash, t.MaxUses, t.ExpiresAt, t.CreatedBy)
	if err != nil {
		return fmt.Errorf("create mdm enroll token: %w", err)
	}
	return nil
}

// ListMDMEnrollTokens lists 200 links, the ones that still work first, so
// none of those is out of reach of being revoked, and says how many there are.
func (s *Store) ListMDMEnrollTokens(ctx context.Context) (list []MDMEnrollToken, total int, err error) {
	rows, err := s.pool.Query(ctx, `SELECT id, label, max_uses, uses, expires_at, revoked_at, created_by, created_at, count(*) OVER ()
FROM mdm_enroll_tokens ORDER BY (revoked_at IS NULL AND expires_at > now() AND uses < max_uses) DESC, created_at DESC LIMIT 200`)
	if err != nil {
		return nil, 0, fmt.Errorf("list mdm enroll tokens: %w", err)
	}
	defer rows.Close()
	out := []MDMEnrollToken{}
	for rows.Next() {
		var t MDMEnrollToken
		if err := rows.Scan(&t.ID, &t.Label, &t.MaxUses, &t.Uses, &t.ExpiresAt, &t.RevokedAt, &t.CreatedBy, &t.CreatedAt, &total); err != nil {
			return nil, 0, err
		}
		out = append(out, t)
	}
	return out, total, rows.Err()
}

// RevokeMDMEnrollToken reports whether a live token was revoked.
func (s *Store) RevokeMDMEnrollToken(ctx context.Context, id string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE mdm_enroll_tokens SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, id)
	if err != nil {
		return false, fmt.Errorf("revoke mdm enroll token: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// UseMDMEnrollToken spends one use of a live token, atomically, and
// returns its id; "" when the token is unknown, revoked, expired or used
// up.
func (s *Store) UseMDMEnrollToken(ctx context.Context, hash string) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `UPDATE mdm_enroll_tokens SET uses = uses + 1
WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now() AND uses < max_uses RETURNING id`, hash).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("use mdm enroll token: %w", err)
	}
	return id, nil
}

// MDMEnrollTokenOpen says whether a token can still be used, without using it.
func (s *Store) MDMEnrollTokenOpen(ctx context.Context, hash string) (bool, error) {
	var open bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_enroll_tokens
WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now() AND uses < max_uses)`, hash).Scan(&open)
	if err != nil {
		return false, fmt.Errorf("look up mdm enroll token: %w", err)
	}
	return open, nil
}

// ReturnMDMEnrollToken gives back a use that led to no profile.
func (s *Store) ReturnMDMEnrollToken(ctx context.Context, id string) error {
	if _, err := s.pool.Exec(ctx, `UPDATE mdm_enroll_tokens SET uses = uses - 1 WHERE id = $1 AND uses > 0`, id); err != nil {
		return fmt.Errorf("return mdm enroll token: %w", err)
	}
	return nil
}

// --- identities -------------------------------------------------------------

// MDMIdentity is one issued device identity certificate.
type MDMIdentity struct {
	Serial      string
	Fingerprint string
	TokenID     string
	UDID        string
	IssuedAt    time.Time
	NotAfter    time.Time
	// RevokedAt is set too once a replaced identity's RetireAt has passed.
	RevokedAt *time.Time
	// Renews is the serial of the identity this one was issued to replace.
	Renews string
	// RetireAt is set when a renewal replaced this identity.
	RetireAt *time.Time
	// BaseURL is the console URL the enrollment profile named.
	BaseURL string
	// CA is the fingerprint of the CA that issued it.
	CA string
	// BootstrapToken and UserChannel say what the enrollment profile
	// carrying it announced.
	BootstrapToken, UserChannel bool
}

func (s *Store) CreateMDMIdentity(ctx context.Context, id MDMIdentity) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO mdm_identities (serial, fingerprint, token_id, not_after, udid, renews, base_url,
	ca, bootstrap_token, user_channel) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		id.Serial, id.Fingerprint, id.TokenID, id.NotAfter, id.UDID, id.Renews, id.BaseURL, id.CA, id.BootstrapToken, id.UserChannel)
	if err != nil {
		return fmt.Errorf("create mdm identity: %w", err)
	}
	return nil
}

// GetMDMIdentity returns the identity, or nil when this server never
// issued it.
func (s *Store) GetMDMIdentity(ctx context.Context, serial string) (*MDMIdentity, error) {
	var id MDMIdentity
	err := s.pool.QueryRow(ctx, `SELECT serial, fingerprint, token_id, udid, issued_at, not_after,
	COALESCE(revoked_at, CASE WHEN retire_at <= now() THEN retire_at END), renews, retire_at, base_url,
	ca, bootstrap_token, user_channel FROM mdm_identities WHERE serial = $1`, serial).
		Scan(&id.Serial, &id.Fingerprint, &id.TokenID, &id.UDID, &id.IssuedAt, &id.NotAfter, &id.RevokedAt, &id.Renews, &id.RetireAt, &id.BaseURL,
			&id.CA, &id.BootstrapToken, &id.UserChannel)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get mdm identity: %w", err)
	}
	return &id, nil
}

// BindMDMIdentity ties an unbound identity to a UDID. It reports false
// when the identity is revoked or already speaks for another device.
func (s *Store) BindMDMIdentity(ctx context.Context, serial, udid string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE mdm_identities SET udid = $2
WHERE serial = $1 AND revoked_at IS NULL AND (udid = '' OR udid = $2)`, serial, udid)
	if err != nil {
		return false, fmt.Errorf("bind mdm identity: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// RevokeMDMIdentities revokes every identity bound to a UDID except keep.
func (s *Store) RevokeMDMIdentities(ctx context.Context, udid, keep string) error {
	_, err := s.pool.Exec(ctx, `UPDATE mdm_identities SET revoked_at = now() WHERE udid = $1 AND serial <> $2 AND revoked_at IS NULL`, udid, keep)
	if err != nil {
		return fmt.Errorf("revoke mdm identities: %w", err)
	}
	return nil
}

// PromoteMDMIdentity makes a renewed identity the device's current one, on
// the device's first use of it, and lets the ones before it work for grace
// longer. It reports false when serial is not a live renewal for the
// device, or is not newer than the identity in use: an identity can only
// be replaced by a later one. A renewal issued after serial is left alone,
// because the device may be installing it at this moment.
func (s *Store) PromoteMDMIdentity(ctx context.Context, udid, serial string, grace time.Duration) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE mdm_devices d SET identity_serial = n.serial FROM mdm_identities n
WHERE d.udid = $1 AND n.serial = $2 AND n.udid = d.udid AND n.renews <> '' AND n.revoked_at IS NULL AND n.retire_at IS NULL
  AND d.identity_serial <> n.serial
  AND NOT EXISTS (SELECT 1 FROM mdm_identities c WHERE c.serial = d.identity_serial AND c.issued_at >= n.issued_at)`, udid, serial)
	if err != nil {
		return false, fmt.Errorf("promote mdm identity: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_identities o SET retire_at = now() + make_interval(secs => $3) FROM mdm_identities n
WHERE n.serial = $2 AND o.udid = $1 AND o.serial <> $2 AND o.issued_at <= n.issued_at AND o.revoked_at IS NULL AND o.retire_at IS NULL`,
		udid, serial, grace.Seconds()); err != nil {
		return false, fmt.Errorf("promote mdm identity: %w", err)
	}
	// Using the new identity is the proof the renewal worked, so it is not
	// sent again even if the device's answer to it was lost.
	if _, err := tx.Exec(ctx, `UPDATE mdm_commands SET state = 'acknowledged', finished_at = now(), updated_at = now()
WHERE udid = $1 AND request_type = $2 AND state IN ('queued','sent','not_now')`, udid, mdm.CmdRenewIdentity); err != nil {
		return false, fmt.Errorf("promote mdm identity: %w", err)
	}
	return true, tx.Commit(ctx)
}

// MDMDevicesToRenew lists enrolled devices whose identity is still good but
// expires before `before`, soonest first, leaving out those with a renewal
// waiting or asked for since `since`. oldCA, when set, adds those whose
// identity the CA with that fingerprint issued, whenever it expires.
func (s *Store) MDMDevicesToRenew(ctx context.Context, before, since time.Time, oldCA string, limit int) ([]MDMDevice, error) {
	return s.queryMDMDevices(ctx, ` WHERE d.enrolled AND i.not_after > now() AND (i.not_after < $1 OR ($5 <> '' AND i.ca = $5))
  AND NOT EXISTS (SELECT 1 FROM mdm_commands c WHERE c.udid = d.udid AND c.request_type = $2
    AND (c.created_at > $3 OR c.state IN ('queued','sent','not_now')))
ORDER BY i.not_after, d.udid LIMIT $4`, before, mdm.CmdRenewIdentity, since, limit, oldCA)
}

// --- devices ----------------------------------------------------------------

// MDMDevice is an enrolled (or formerly enrolled) device.
type MDMDevice struct {
	UDID           string          `json:"udid"`
	SerialNumber   string          `json:"serial_number"`
	Model          string          `json:"model"`
	ModelName      string          `json:"model_name"`
	ProductName    string          `json:"product_name"`
	OSVersion      string          `json:"os_version"`
	BuildVersion   string          `json:"build_version"`
	DeviceName     string          `json:"device_name"`
	IdentitySerial string          `json:"-"`
	Topic          string          `json:"-"`
	PushToken      []byte          `json:"-"`
	PushMagic      string          `json:"-"`
	HasPushToken   bool            `json:"has_push_token"`
	AgentID        string          `json:"agent_id"`
	Enrolled       bool            `json:"enrolled"`
	EnrolledAt     time.Time       `json:"enrolled_at"`
	LastSeenAt     time.Time       `json:"last_seen_at"`
	CheckedOutAt   *time.Time      `json:"checked_out_at,omitempty"`
	LastPushAt     *time.Time      `json:"last_push_at,omitempty"`
	LastPushError  string          `json:"last_push_error,omitempty"`
	DeviceInfo     json.RawMessage `json:"device_info,omitempty"`
	DeviceInfoAt   *time.Time      `json:"device_info_at,omitempty"`
	SecurityInfo   json.RawMessage `json:"security_info,omitempty"`
	SecurityInfoAt *time.Time      `json:"security_info_at,omitempty"`
	Apps           json.RawMessage `json:"apps,omitempty"`
	AppsAt         *time.Time      `json:"apps_at,omitempty"`
	Profiles       json.RawMessage `json:"profiles,omitempty"`
	ProfilesAt     *time.Time      `json:"profiles_at,omitempty"`
	// IdentityExpiresAt is when the certificate the Mac signs its messages
	// with runs out; past it the Mac must enroll again.
	IdentityExpiresAt *time.Time `json:"identity_expires_at,omitempty"`
	// BootstrapTokenSince is when the Mac escrowed the bootstrap token this
	// server holds for it; absent when it holds none. The token itself is
	// never shown.
	BootstrapTokenSince *time.Time `json:"bootstrap_token_since,omitempty"`
	// AnnouncesBootstrapToken and AnnouncesUserChannel say whether the
	// Mac's enrollment profile offers them. Renewing the identity adds the
	// first; only enrolling again adds the second.
	AnnouncesBootstrapToken bool `json:"announces_bootstrap_token"`
	AnnouncesUserChannel    bool `json:"announces_user_channel"`
	// CutOff says the Mac's identity was revoked under it, by retiring the
	// CA that issued it: it has to enroll again.
	CutOff bool `json:"cut_off"`
	// What the Mac last answered about software updates, as it said it.
	OSUpdates        json.RawMessage `json:"-"`
	OSUpdatesAt      *time.Time      `json:"-"`
	OSUpdateStatus   json.RawMessage `json:"-"`
	OSUpdateStatusAt *time.Time      `json:"-"`
	// Declarative management: see mdm_declarative.go.
	DDMOnAt         *time.Time            `json:"-"`
	DDMStatus       mdm.DeclarativeStatus `json:"-"`
	DDMStatusAt     *time.Time            `json:"-"`
	DDMFetchedToken string                `json:"-"`
	DDMWantToken    string                `json:"-"`
	DDMSettings     *mdm.UpdateSettings   `json:"-"`
	DDMSettingsBy   string                `json:"-"`
	DDMSettingsAt   *time.Time            `json:"-"`
	// PendingCommands counts commands still waiting for the device.
	PendingCommands int `json:"pending_commands"`
}

const mdmDeviceColumns = `d.udid, d.serial_number, d.model, d.model_name, d.product_name, d.os_version, d.build_version, d.device_name,
	d.identity_serial, d.topic, d.push_token, d.push_magic, d.agent_id, d.enrolled, d.enrolled_at, d.last_seen_at, d.checked_out_at,
	d.last_push_at, d.last_push_error, i.not_after, d.bootstrap_token_at, COALESCE(i.bootstrap_token, false), COALESCE(i.user_channel, false),
	NOT d.enrolled AND d.checked_out_at IS NULL AND i.revoked_at IS NOT NULL`

const mdmDevicesFrom = ` FROM mdm_devices d LEFT JOIN mdm_identities i ON i.serial = d.identity_serial`

func scanMDMDevice(row pgx.Row, full bool) (*MDMDevice, error) {
	var d MDMDevice
	dest := []any{&d.UDID, &d.SerialNumber, &d.Model, &d.ModelName, &d.ProductName, &d.OSVersion, &d.BuildVersion, &d.DeviceName,
		&d.IdentitySerial, &d.Topic, &d.PushToken, &d.PushMagic, &d.AgentID, &d.Enrolled, &d.EnrolledAt, &d.LastSeenAt, &d.CheckedOutAt,
		&d.LastPushAt, &d.LastPushError, &d.IdentityExpiresAt, &d.BootstrapTokenSince, &d.AnnouncesBootstrapToken,
		&d.AnnouncesUserChannel, &d.CutOff, &d.PendingCommands}
	if full {
		dest = append(dest, &d.DeviceInfo, &d.DeviceInfoAt, &d.SecurityInfo, &d.SecurityInfoAt, &d.Apps, &d.AppsAt, &d.Profiles, &d.ProfilesAt,
			&d.OSUpdates, &d.OSUpdatesAt, &d.OSUpdateStatus, &d.OSUpdateStatusAt, &d.DDMOnAt, &d.DDMStatus, &d.DDMStatusAt, &d.DDMFetchedToken, &d.DDMWantToken,
			&d.DDMSettings, &d.DDMSettingsBy, &d.DDMSettingsAt)
	}
	if err := row.Scan(dest...); err != nil {
		return nil, err
	}
	d.HasPushToken = len(d.PushToken) > 0 && d.PushMagic != ""
	return &d, nil
}

const mdmPendingCount = `(SELECT count(*) FROM mdm_commands c WHERE c.udid = d.udid AND c.state IN ('queued','sent','not_now'))`

// GetMDMDevice returns the device with its stored command results, or nil.
func (s *Store) GetMDMDevice(ctx context.Context, udid string) (*MDMDevice, error) {
	d, err := scanMDMDevice(s.pool.QueryRow(ctx, `SELECT `+mdmDeviceColumns+`, `+mdmPendingCount+`,
	d.device_info, d.device_info_at, d.security_info, d.security_info_at, d.apps, d.apps_at, d.profiles, d.profiles_at,
	d.os_updates, d.os_updates_at, d.os_update_status, d.os_update_status_at, d.ddm_on_at, d.ddm_status, d.ddm_status_at, d.ddm_fetched_token, d.ddm_want_token,
	d.ddm_settings, d.ddm_settings_by, d.ddm_settings_at`+mdmDevicesFrom+` WHERE d.udid = $1`, udid), true)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get mdm device: %w", err)
	}
	return d, nil
}

// ListMDMDevices lists devices without their stored results; agentID, when
// set, keeps the ones linked to that endpoint.
func (s *Store) ListMDMDevices(ctx context.Context, agentID string) ([]MDMDevice, error) {
	const order = ` ORDER BY d.enrolled DESC, lower(d.device_name), d.udid`
	if agentID != "" {
		return s.queryMDMDevices(ctx, ` WHERE d.agent_id = $1`+order, agentID)
	}
	return s.queryMDMDevices(ctx, order)
}

// queryMDMDevices lists devices without their stored results; rest is what
// follows FROM.
func (s *Store) queryMDMDevices(ctx context.Context, rest string, args ...any) ([]MDMDevice, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+mdmDeviceColumns+`, `+mdmPendingCount+mdmDevicesFrom+rest, args...)
	if err != nil {
		return nil, fmt.Errorf("list mdm devices: %w", err)
	}
	defer rows.Close()
	out := []MDMDevice{}
	for rows.Next() {
		d, err := scanMDMDevice(rows, false)
		if err != nil {
			return nil, fmt.Errorf("scan mdm device: %w", err)
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

// MDMAuthenticate records an Authenticate check-in: a new device, or a
// device enrolling again (with a new identity, after which its old ones
// are revoked by the caller). Push credentials are cleared, as Apple
// documents: they come with the TokenUpdate that follows.
//
// Under another identity it is a new enrollment, and what the one before
// left is dropped with it: whoever holds an enrollment link can name a UDID
// that is not enrolled, and must not be handed that Mac's bootstrap token
// or its commands. The Mac itself may have been erased since: an erase it
// never confirmed must not reach it again.
func (s *Store) MDMAuthenticate(ctx context.Context, m *mdm.CheckinMessage, identitySerial string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := mdmForgetEnrollment(ctx, tx, m.UDID, identitySerial); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_devices (udid, serial_number, model, model_name, product_name, os_version, build_version,
	device_name, identity_serial, topic, enrolled, enrolled_at, last_seen_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10, false, now(), now())
ON CONFLICT (udid) DO UPDATE SET serial_number = $2, model = $3, model_name = $4, product_name = $5, os_version = $6,
	build_version = $7, device_name = $8, identity_serial = $9, topic = $10, enrolled = false, push_token = NULL, push_magic = '',
	last_seen_at = now()`,
		m.UDID, m.SerialNumber, m.Model, m.ModelName, m.ProductName, m.OSVersion, m.BuildVersion, m.DeviceName, identitySerial, m.Topic)
	if err != nil {
		return fmt.Errorf("mdm authenticate: %w", err)
	}
	return tx.Commit(ctx)
}

// mdmForgetEnrollment drops the bootstrap token, the users, the open commands
// and the declared update of a device's enrollment, unless its identity is still keepIdentity.
func mdmForgetEnrollment(ctx context.Context, tx pgx.Tx, udid, keepIdentity string) error {
	tag, err := tx.Exec(ctx, `UPDATE mdm_devices SET bootstrap_token_sealed = '', bootstrap_token_at = NULL, `+mdmForgetDDM+`
WHERE udid = $1 AND identity_serial <> $2`, udid, keepIdentity)
	if err != nil {
		return fmt.Errorf("forget mdm enrollment: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_commands SET state = 'cancelled', finished_at = now(), updated_at = now()
WHERE udid = $1 AND state IN ('queued','sent','not_now')`, udid); err != nil {
		return fmt.Errorf("forget mdm enrollment: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mdm_users WHERE udid = $1`, udid); err != nil {
		return fmt.Errorf("forget mdm enrollment: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_os_updates SET `+mdmEndUpdate+` WHERE udid = $1 AND ended_at IS NULL`, udid); err != nil {
		return fmt.Errorf("forget mdm enrollment: %w", err)
	}
	return nil
}

// SetMDMBootstrapToken stores a device's sealed bootstrap token, or removes
// it with "".
func (s *Store) SetMDMBootstrapToken(ctx context.Context, udid, sealed string) error {
	_, err := s.pool.Exec(ctx, `UPDATE mdm_devices SET bootstrap_token_sealed = $2,
	bootstrap_token_at = CASE WHEN $2 = '' THEN NULL ELSE now() END, last_seen_at = now() WHERE udid = $1`, udid, sealed)
	if err != nil {
		return fmt.Errorf("set mdm bootstrap token: %w", err)
	}
	return nil
}

// GetMDMBootstrapToken returns the sealed token, "" when none is held. It
// is not part of MDMDevice, so nothing that shows a device can carry it.
func (s *Store) GetMDMBootstrapToken(ctx context.Context, udid string) (string, error) {
	var sealed string
	err := s.pool.QueryRow(ctx, `SELECT bootstrap_token_sealed FROM mdm_devices WHERE udid = $1`, udid).Scan(&sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get mdm bootstrap token: %w", err)
	}
	return sealed, nil
}

// MDMTokenUpdate stores the push credentials; the first one completes the
// enrollment.
func (s *Store) MDMTokenUpdate(ctx context.Context, udid string, token []byte, pushMagic string) error {
	_, err := s.pool.Exec(ctx, `UPDATE mdm_devices SET push_token = $2, push_magic = $3, last_seen_at = now(),
	enrolled_at = CASE WHEN enrolled THEN enrolled_at ELSE now() END, enrolled = true, checked_out_at = NULL WHERE udid = $1`,
		udid, token, pushMagic)
	if err != nil {
		return fmt.Errorf("mdm token update: %w", err)
	}
	return nil
}

// MDMCheckOut records that the device removed its enrollment. What it had
// not yet answered it will not do any more, so it is cancelled.
func (s *Store) MDMCheckOut(ctx context.Context, udid string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE mdm_devices SET enrolled = false, checked_out_at = now(), push_token = NULL, push_magic = '',
	last_seen_at = now() WHERE udid = $1`, udid); err != nil {
		return fmt.Errorf("mdm check out: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_commands SET state = 'cancelled', finished_at = now(), updated_at = now()
WHERE udid = $1 AND state IN ('queued','not_now')`, udid); err != nil {
		return fmt.Errorf("mdm check out: %w", err)
	}
	if err := mdmForgetEnrollment(ctx, tx, udid, ""); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// TouchMDMDevice records that the device was heard from.
func (s *Store) TouchMDMDevice(ctx context.Context, udid string) error {
	_, err := s.pool.Exec(ctx, `UPDATE mdm_devices SET last_seen_at = now() WHERE udid = $1`, udid)
	return err
}

// SetMDMDeviceAgent links (or, with "", unlinks) the device's endpoint.
func (s *Store) SetMDMDeviceAgent(ctx context.Context, udid, agentID string) error {
	_, err := s.pool.Exec(ctx, `UPDATE mdm_devices SET agent_id = $2 WHERE udid = $1 AND agent_id <> $2`, udid, agentID)
	return err
}

// SetMDMPushResult records the last push attempt.
func (s *Store) SetMDMPushResult(ctx context.Context, udid, pushErr string) error {
	_, err := s.pool.Exec(ctx, `UPDATE mdm_devices SET last_push_at = now(), last_push_error = $2 WHERE udid = $1`, udid, pushErr)
	return err
}

// SetMDMDeviceResult stores a query command's answer on the device:
// kind is the request type. DeviceInformation also refreshes the fields
// the device list shows.
func (s *Store) SetMDMDeviceResult(ctx context.Context, udid, kind string, value json.RawMessage) error {
	var q string
	switch kind {
	case mdm.CmdDeviceInformation:
		q = `UPDATE mdm_devices SET device_info = $2, device_info_at = now(),
	device_name = COALESCE(NULLIF($2::jsonb->>'DeviceName', ''), device_name),
	os_version = COALESCE(NULLIF($2::jsonb->>'OSVersion', ''), os_version),
	build_version = COALESCE(NULLIF($2::jsonb->>'BuildVersion', ''), build_version),
	serial_number = COALESCE(NULLIF($2::jsonb->>'SerialNumber', ''), serial_number) WHERE udid = $1`
	case mdm.CmdSecurityInfo:
		q = `UPDATE mdm_devices SET security_info = $2, security_info_at = now() WHERE udid = $1`
	case mdm.CmdInstalledApplicationList:
		q = `UPDATE mdm_devices SET apps = $2, apps_at = now() WHERE udid = $1`
	case mdm.CmdAvailableOSUpdates:
		q = `UPDATE mdm_devices SET os_updates = $2, os_updates_at = now() WHERE udid = $1`
	case mdm.CmdOSUpdateStatus:
		q = `UPDATE mdm_devices SET os_update_status = $2, os_update_status_at = now() WHERE udid = $1`
	case mdm.CmdProfileList:
		q = `UPDATE mdm_devices SET profiles = $2, profiles_at = now() WHERE udid = $1`
	default:
		return fmt.Errorf("no stored result for %s", kind)
	}
	_, err := s.pool.Exec(ctx, q, udid, value)
	return err
}

// DeleteMDMDevice removes the device and its command history, and
// revokes its identities so it cannot come back without enrolling again.
func (s *Store) DeleteMDMDevice(ctx context.Context, udid string) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `DELETE FROM mdm_devices WHERE udid = $1`, udid)
	if err != nil {
		return false, fmt.Errorf("delete mdm device: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_identities SET revoked_at = now() WHERE udid = $1 AND revoked_at IS NULL`, udid); err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, tx.Commit(ctx)
}

// --- commands ---------------------------------------------------------------

// MDMCommand is one command in a device's queue.
type MDMCommand struct {
	UUID string `json:"uuid"`
	UDID string `json:"udid"`
	// UserID is the user whose channel it goes to; absent for the Mac itself.
	UserID        string          `json:"user_id,omitempty"`
	RequestType   string          `json:"request_type"`
	Params        json.RawMessage `json:"params"`
	ProfileID     string          `json:"profile_id,omitempty"`
	ProfileSHA256 string          `json:"-"`
	Payload       []byte          `json:"-"`
	PayloadSealed bool            `json:"-"`
	PINSealed     string          `json:"-"`
	HasPIN        bool            `json:"has_pin"`
	State         string          `json:"state"`
	Deliveries    int             `json:"deliveries"`
	RequestedBy   string          `json:"requested_by"`
	ApprovalID    string          `json:"approval_id,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	SentAt        *time.Time      `json:"sent_at,omitempty"`
	FinishedAt    *time.Time      `json:"finished_at,omitempty"`
	UpdatedAt     time.Time       `json:"updated_at"`
	Result        json.RawMessage `json:"result,omitempty"`
	ErrorChain    json.RawMessage `json:"error_chain"`
}

const mdmCommandColumns = `uuid, udid, user_id, request_type, params, profile_id, payload, payload_sealed, pin_sealed, state, deliveries,
	requested_by, approval_id, created_at, sent_at, finished_at, updated_at, result, error_chain`

func scanMDMCommand(row pgx.Row) (*MDMCommand, error) {
	var c MDMCommand
	if err := row.Scan(&c.UUID, &c.UDID, &c.UserID, &c.RequestType, &c.Params, &c.ProfileID, &c.Payload, &c.PayloadSealed, &c.PINSealed,
		&c.State, &c.Deliveries, &c.RequestedBy, &c.ApprovalID, &c.CreatedAt, &c.SentAt, &c.FinishedAt, &c.UpdatedAt,
		&c.Result, &c.ErrorChain); err != nil {
		return nil, err
	}
	c.HasPIN = c.PINSealed != ""
	return &c, nil
}

// EnqueueMDMCommand adds a command to its device's queue.
func (s *Store) EnqueueMDMCommand(ctx context.Context, c MDMCommand) error {
	if len(c.Params) == 0 {
		c.Params = json.RawMessage(`{}`)
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO mdm_commands (uuid, udid, request_type, params, profile_id, payload, payload_sealed,
	pin_sealed, requested_by, approval_id, profile_sha256, user_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		c.UUID, c.UDID, c.RequestType, c.Params, c.ProfileID, c.Payload, c.PayloadSealed, c.PINSealed, c.RequestedBy, c.ApprovalID, c.ProfileSHA256, c.UserID)
	if err != nil {
		return fmt.Errorf("enqueue mdm command: %w", err)
	}
	return nil
}

// GetMDMCommand returns the command, or nil.
func (s *Store) GetMDMCommand(ctx context.Context, uuid string) (*MDMCommand, error) {
	c, err := scanMDMCommand(s.pool.QueryRow(ctx, `SELECT `+mdmCommandColumns+` FROM mdm_commands WHERE uuid = $1`, uuid))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get mdm command: %w", err)
	}
	return c, nil
}

// ListMDMCommands is a device's command history, newest first.
func (s *Store) ListMDMCommands(ctx context.Context, udid string, limit int) ([]MDMCommand, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	return s.queryMDMCommands(ctx, ` WHERE udid = $1 ORDER BY created_at DESC LIMIT $2`, udid, limit)
}

// CountMDMCommands is how many commands ListMDMCommands lists without a limit.
func (s *Store) CountMDMCommands(ctx context.Context, udid string) (int, error) {
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_commands WHERE udid = $1`, udid).Scan(&n); err != nil {
		return 0, fmt.Errorf("count mdm commands: %w", err)
	}
	return n, nil
}

// ListMDMUpdateCommands lists the macOS updates asked of a device, newest
// first: the history above is cut, and queries would push them out of it.
func (s *Store) ListMDMUpdateCommands(ctx context.Context, udid string) ([]MDMCommand, error) {
	return s.queryMDMCommands(ctx, ` WHERE udid = $1 AND request_type = $2 ORDER BY created_at DESC LIMIT 50`, udid, mdm.CmdScheduleOSUpdate)
}

// MDMDevicesUpdating lists enrolled devices that accepted a macOS update
// since `since` and have not been asked how it stands since `asked`.
func (s *Store) MDMDevicesUpdating(ctx context.Context, since, asked time.Time) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT d.udid FROM mdm_devices d WHERE d.enrolled
  AND EXISTS (SELECT 1 FROM mdm_commands c WHERE c.udid = d.udid AND c.request_type = $1 AND c.sent_at > $2)
  AND NOT EXISTS (SELECT 1 FROM mdm_commands c WHERE c.udid = d.udid AND c.request_type = $3
    AND (c.created_at > $4 OR c.state IN ('queued','sent','not_now')))
ORDER BY d.udid LIMIT 500`, mdm.CmdScheduleOSUpdate, since, mdm.CmdDeviceInformation, asked)
	if err != nil {
		return nil, fmt.Errorf("mdm devices updating: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// queryMDMCommands lists commands without their payloads; rest is what
// follows FROM.
func (s *Store) queryMDMCommands(ctx context.Context, rest string, args ...any) ([]MDMCommand, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+mdmCommandColumns+` FROM mdm_commands`+rest, args...)
	if err != nil {
		return nil, fmt.Errorf("list mdm commands: %w", err)
	}
	defer rows.Close()
	out := []MDMCommand{}
	for rows.Next() {
		c, err := scanMDMCommand(rows)
		if err != nil {
			return nil, fmt.Errorf("scan mdm command: %w", err)
		}
		c.Payload = nil
		out = append(out, *c)
	}
	return out, rows.Err()
}

// MDMIdle applies the start of a new device session to its queue
// (mdm.IdleTransition): deferred commands are offered again, and ones
// delivered without an answer are offered again or, past the limit, failed.
// userID is the user whose channel it is, "" for the Mac's own: the two are
// separate sessions with separate queues.
func (s *Store) MDMIdle(ctx context.Context, udid, userID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT uuid, state, deliveries FROM mdm_commands WHERE udid = $1 AND user_id = $2 AND state IN ('sent','not_now') FOR UPDATE`, udid, userID)
	if err != nil {
		return fmt.Errorf("mdm idle: %w", err)
	}
	type row struct {
		uuid, state string
		deliveries  int
	}
	var pending []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.uuid, &r.state, &r.deliveries); err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, r := range pending {
		next, ok := mdm.IdleTransition(r.state, r.deliveries)
		if !ok {
			continue
		}
		if next == mdm.StateError {
			_, err = tx.Exec(ctx, `UPDATE mdm_commands SET state = $2, finished_at = now(), updated_at = now(),
	error_chain = $3 WHERE uuid = $1`, r.uuid, next, mdmNoAnswerChain)
		} else {
			_, err = tx.Exec(ctx, `UPDATE mdm_commands SET state = $2, updated_at = now() WHERE uuid = $1`, r.uuid, next)
		}
		if err != nil {
			return fmt.Errorf("mdm idle: %w", err)
		}
	}
	return tx.Commit(ctx)
}

var mdmNoAnswerChain = json.RawMessage(fmt.Sprintf(`[{"code":0,"domain":"mustra","description":"delivered %d times without an answer; not sent again"}]`, mdm.MaxDeliveries))

// MDMRecordReport applies a device's report about one of its commands and
// returns the command as it now stands. A report about a command this
// device was never given returns nil; one repeating a finished command's
// outcome returns it unchanged with mdm.ErrAlreadyFinal.
func (s *Store) MDMRecordReport(ctx context.Context, udid, uuid, status string, result, errorChain json.RawMessage) (*MDMCommand, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	c, err := scanMDMCommand(tx.QueryRow(ctx, `SELECT `+mdmCommandColumns+` FROM mdm_commands WHERE uuid = $1 AND udid = $2 FOR UPDATE`, uuid, udid))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("mdm report: %w", err)
	}
	next, terr := mdm.ReportTransition(c.State, status)
	if terr != nil {
		return c, terr
	}
	if len(errorChain) == 0 {
		errorChain = json.RawMessage(`[]`)
	}
	var finished any
	if mdm.Final(next) {
		finished = time.Now()
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_commands SET state = $2, result = COALESCE($3, result), error_chain = $4,
	finished_at = COALESCE($5, finished_at), updated_at = now() WHERE uuid = $1`, uuid, next, nullJSON(result), errorChain, finished); err != nil {
		return nil, fmt.Errorf("mdm report: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	c.State, c.ErrorChain = next, errorChain
	if result != nil {
		c.Result = result
	}
	return c, nil
}

func nullJSON(v json.RawMessage) any {
	if len(v) == 0 {
		return nil
	}
	return v
}

// MDMNextCommand takes the oldest queued command for the device, or for
// one of its users, marks it sent and returns it; nil when there is none.
func (s *Store) MDMNextCommand(ctx context.Context, udid, userID string) (*MDMCommand, error) {
	c, err := scanMDMCommand(s.pool.QueryRow(ctx, `UPDATE mdm_commands SET state = 'sent', deliveries = deliveries + 1,
	sent_at = now(), updated_at = now()
WHERE uuid = (SELECT uuid FROM mdm_commands WHERE udid = $1 AND user_id = $2 AND state = 'queued' ORDER BY created_at, uuid LIMIT 1 FOR UPDATE SKIP LOCKED)
RETURNING `+mdmCommandColumns, udid, userID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("mdm next command: %w", err)
	}
	return c, nil
}

// CancelMDMCommand cancels a command the device has not been sent (or has
// deferred). It reports false when the command is already with the device
// or finished.
func (s *Store) CancelMDMCommand(ctx context.Context, udid, uuid string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE mdm_commands SET state = 'cancelled', finished_at = now(), updated_at = now()
WHERE uuid = $1 AND udid = $2 AND state IN ('queued','not_now')`, uuid, udid)
	if err != nil {
		return false, fmt.Errorf("cancel mdm command: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// ExpireMDMCommands retires commands still waiting after maxAge: a device
// gone that long is not coming back for them, and a lock or erase queued
// a month ago is no longer what anyone decided. DeclarativeManagement is
// the exception: it only has the Mac fetch what is declared now, and a Mac
// that never got it would go on enforcing an update since withdrawn.
func (s *Store) ExpireMDMCommands(ctx context.Context, maxAge time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE mdm_commands SET state = 'expired', finished_at = now(), updated_at = now()
WHERE state IN ('queued','sent','not_now') AND created_at < $1 AND request_type <> $2`, time.Now().Add(-maxAge), mdm.CmdDeclarativeManagement)
	if err != nil {
		return 0, fmt.Errorf("expire mdm commands: %w", err)
	}
	return tag.RowsAffected(), nil
}

// mdmCommandWaiting is a command c that the next session would deliver: one
// not sent yet, or one sent since `before` ($1) without an answer, which
// happens when the connection drops between the two. Only a new session
// sends it again, and without a push there may be none for days. Not while a
// restart, shutdown or erase is the one unanswered: it probably happened,
// and a push would only repeat it.
const mdmCommandWaiting = `(c.state = 'queued' OR (c.state = 'sent' AND c.sent_at < $1 AND NOT EXISTS (
    SELECT 1 FROM mdm_commands p WHERE p.udid = c.udid AND p.user_id = c.user_id AND p.state = 'sent'
      AND p.request_type IN ('RestartDevice', 'ShutDownDevice', 'EraseDevice'))))`

// MDMDevicesToPush lists enrolled devices with a command waiting that
// were last pushed before `before` (or never).
func (s *Store) MDMDevicesToPush(ctx context.Context, before time.Time) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT d.udid FROM mdm_devices d
WHERE d.enrolled AND d.push_token IS NOT NULL AND (d.last_push_at IS NULL OR d.last_push_at < $1)
  AND EXISTS (SELECT 1 FROM mdm_commands c WHERE c.udid = d.udid AND c.user_id = '' AND `+mdmCommandWaiting+`)
ORDER BY d.last_push_at NULLS FIRST LIMIT 500`, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// --- users ------------------------------------------------------------------

// MDMUser is a local user of a Mac whose channel is open: profiles can be
// installed for that user alone.
type MDMUser struct {
	UDID          string          `json:"-"`
	UserID        string          `json:"user_id"`
	ShortName     string          `json:"short_name"`
	LongName      string          `json:"long_name"`
	PushToken     []byte          `json:"-"`
	PushMagic     string          `json:"-"`
	Since         time.Time       `json:"since"`
	LastSeenAt    time.Time       `json:"last_seen_at"`
	LastPushAt    *time.Time      `json:"last_push_at,omitempty"`
	LastPushError string          `json:"last_push_error,omitempty"`
	Profiles      json.RawMessage `json:"profiles,omitempty"`
	ProfilesAt    *time.Time      `json:"profiles_at,omitempty"`
}

// ListMDMUsers lists a device's users by name.
func (s *Store) ListMDMUsers(ctx context.Context, udid string) ([]MDMUser, error) {
	rows, err := s.pool.Query(ctx, `SELECT udid, user_id, short_name, long_name, push_token, push_magic, since, last_seen_at,
	last_push_at, last_push_error, profiles, profiles_at FROM mdm_users WHERE udid = $1 ORDER BY lower(short_name), user_id`, udid)
	if err != nil {
		return nil, fmt.Errorf("list mdm users: %w", err)
	}
	defer rows.Close()
	out := []MDMUser{}
	for rows.Next() {
		var u MDMUser
		if err := rows.Scan(&u.UDID, &u.UserID, &u.ShortName, &u.LongName, &u.PushToken, &u.PushMagic, &u.Since, &u.LastSeenAt,
			&u.LastPushAt, &u.LastPushError, &u.Profiles, &u.ProfilesAt); err != nil {
			return nil, fmt.Errorf("scan mdm user: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// GetMDMUser returns one user of a device, or nil.
func (s *Store) GetMDMUser(ctx context.Context, udid, userID string) (*MDMUser, error) {
	users, err := s.ListMDMUsers(ctx, udid)
	if err != nil {
		return nil, err
	}
	for i := range users {
		if users[i].UserID == userID {
			return &users[i], nil
		}
	}
	return nil, nil
}

// UpsertMDMUser records a user's channel and push credentials. It reports
// whether the user is new; ok is false when the device already has max users.
func (s *Store) UpsertMDMUser(ctx context.Context, u MDMUser, max int) (isNew, ok bool, err error) {
	err = s.pool.QueryRow(ctx, `INSERT INTO mdm_users (udid, user_id, short_name, long_name, push_token, push_magic)
SELECT $1,$2,$3,$4,$5,$6 WHERE EXISTS (SELECT 1 FROM mdm_users WHERE udid = $1 AND user_id = $2)
	OR (SELECT count(*) FROM mdm_users WHERE udid = $1) < $7
ON CONFLICT (udid, user_id) DO UPDATE SET short_name = $3, long_name = $4, push_token = $5, push_magic = $6, last_seen_at = now()
RETURNING xmax = 0`, u.UDID, u.UserID, u.ShortName, u.LongName, u.PushToken, u.PushMagic, max).Scan(&isNew)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("upsert mdm user: %w", err)
	}
	return isNew, true, nil
}

// DeleteMDMUser closes a user's channel and cancels what waited for it.
func (s *Store) DeleteMDMUser(ctx context.Context, udid, userID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE mdm_commands SET state = 'cancelled', finished_at = now(), updated_at = now()
WHERE udid = $1 AND user_id = $2 AND state IN ('queued','sent','not_now')`, udid, userID); err != nil {
		return fmt.Errorf("delete mdm user: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mdm_users WHERE udid = $1 AND user_id = $2`, udid, userID); err != nil {
		return fmt.Errorf("delete mdm user: %w", err)
	}
	return tx.Commit(ctx)
}

// TouchMDMUser records that the user's channel was heard from.
func (s *Store) TouchMDMUser(ctx context.Context, udid, userID string) error {
	_, err := s.pool.Exec(ctx, `UPDATE mdm_users SET last_seen_at = now() WHERE udid = $1 AND user_id = $2`, udid, userID)
	return err
}

// SetMDMUserProfiles stores the user's own profile list.
func (s *Store) SetMDMUserProfiles(ctx context.Context, udid, userID string, value json.RawMessage) error {
	_, err := s.pool.Exec(ctx, `UPDATE mdm_users SET profiles = $3, profiles_at = now() WHERE udid = $1 AND user_id = $2`, udid, userID, value)
	return err
}

// SetMDMUserPushResult records the last push to a user's channel.
func (s *Store) SetMDMUserPushResult(ctx context.Context, udid, userID, pushErr string) error {
	_, err := s.pool.Exec(ctx, `UPDATE mdm_users SET last_push_at = now(), last_push_error = $3 WHERE udid = $1 AND user_id = $2`, udid, userID, pushErr)
	return err
}

// MDMUsersToPush lists users of enrolled devices with a command waiting
// that were last pushed before `before` (or never).
func (s *Store) MDMUsersToPush(ctx context.Context, before time.Time) ([]MDMUser, error) {
	rows, err := s.pool.Query(ctx, `SELECT u.udid, u.user_id FROM mdm_users u JOIN mdm_devices d ON d.udid = u.udid
WHERE d.enrolled AND (u.last_push_at IS NULL OR u.last_push_at < $1)
  AND EXISTS (SELECT 1 FROM mdm_commands c WHERE c.udid = u.udid AND c.user_id = u.user_id AND `+mdmCommandWaiting+`)
ORDER BY u.last_push_at NULLS FIRST LIMIT 500`, before)
	if err != nil {
		return nil, fmt.Errorf("mdm users to push: %w", err)
	}
	defer rows.Close()
	var out []MDMUser
	for rows.Next() {
		var u MDMUser
		if err := rows.Scan(&u.UDID, &u.UserID); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// --- profile library --------------------------------------------------------

// MDMProfile is a library profile. Content is loaded only by GetMDMProfile.
type MDMProfile struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Identifier   string    `json:"identifier"`
	DisplayName  string    `json:"display_name"`
	Description  string    `json:"description"`
	Organization string    `json:"organization"`
	PayloadTypes []string  `json:"payload_types"`
	Signed       bool      `json:"signed"`
	Size         int       `json:"size"`
	SHA256       string    `json:"sha256"`
	CreatedBy    string    `json:"created_by"`
	CreatedAt    time.Time `json:"created_at"`
	// UpdatedBy and UpdatedAt are who last replaced or renamed it, and when.
	UpdatedBy string     `json:"updated_by,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	Content   []byte     `json:"-"`
}

// MDMProfileChange is one entry of a library profile's history.
type MDMProfileChange struct {
	At    time.Time `json:"at"`
	Actor string    `json:"actor"`
	// Action is added, replaced, renamed or deleted.
	Action string `json:"action"`
	SHA256 string `json:"sha256"`
	// Changes names what differs from the version before: payload types
	// and setting names, never a setting's value.
	Changes     []string `json:"changes"`
	Identifier  string   `json:"-"`
	PayloadUUID string   `json:"-"`
}

func addMDMProfileChange(ctx context.Context, tx pgx.Tx, id string, c MDMProfileChange) error {
	if c.Changes == nil {
		c.Changes = []string{}
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_profile_history (profile_id, actor, action, identifier, payload_uuid, sha256, changes)
VALUES ($1,$2,$3,$4,$5,$6,$7)`, id, c.Actor, c.Action, c.Identifier, c.PayloadUUID, c.SHA256, c.Changes)
	if err != nil {
		return fmt.Errorf("record mdm profile change: %w", err)
	}
	return nil
}

// CreateMDMProfile adds a profile and starts its history. payloadUUID is
// what a Mac that has this version reports.
func (s *Store) CreateMDMProfile(ctx context.Context, p MDMProfile, payloadUUID string) error {
	if p.PayloadTypes == nil {
		p.PayloadTypes = []string{}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `INSERT INTO mdm_profiles (id, name, identifier, display_name, description, organization, payload_types,
	signed, content, sha256, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		p.ID, p.Name, p.Identifier, p.DisplayName, p.Description, p.Organization, p.PayloadTypes, p.Signed, p.Content, p.SHA256, p.CreatedBy)
	if err != nil {
		return fmt.Errorf("create mdm profile: %w", err)
	}
	if err := addMDMProfileChange(ctx, tx, p.ID, MDMProfileChange{Actor: p.CreatedBy, Action: "added", Identifier: p.Identifier,
		PayloadUUID: payloadUUID, SHA256: p.SHA256}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ReplaceMDMProfile saves p over the version whose content hash is
// beforeSHA and records the change. It reports false when the profile is
// gone or no longer that version, so two edits at once cannot record a
// comparison with content that was never replaced. beforeUUID fills in the
// replaced version's payload UUID where its history lacks one.
func (s *Store) ReplaceMDMProfile(ctx context.Context, p MDMProfile, beforeSHA, beforeUUID string, c MDMProfileChange) (bool, error) {
	if p.PayloadTypes == nil {
		p.PayloadTypes = []string{}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE mdm_profiles SET name = $2, display_name = $3, description = $4, organization = $5, payload_types = $6,
	signed = $7, content = $8, sha256 = $9, updated_by = $10, updated_at = now() WHERE id = $1 AND sha256 = $11`,
		p.ID, p.Name, p.DisplayName, p.Description, p.Organization, p.PayloadTypes, p.Signed, p.Content, p.SHA256, c.Actor, beforeSHA)
	if err != nil {
		return false, fmt.Errorf("replace mdm profile: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_history SET payload_uuid = $3 WHERE profile_id = $1 AND sha256 = $2 AND payload_uuid = ''`,
		p.ID, beforeSHA, beforeUUID); err != nil {
		return false, fmt.Errorf("replace mdm profile: %w", err)
	}
	if err := addMDMProfileChange(ctx, tx, p.ID, c); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

// ListMDMProfileHistory is a profile's newest 200 changes, newest first, and
// how many there are. A deleted profile keeps its history.
func (s *Store) ListMDMProfileHistory(ctx context.Context, id string) (list []MDMProfileChange, total int, err error) {
	rows, err := s.pool.Query(ctx, `SELECT at, actor, action, sha256, changes, identifier, payload_uuid, count(*) OVER () FROM mdm_profile_history
WHERE profile_id = $1 ORDER BY at DESC, id DESC LIMIT 200`, id)
	if err != nil {
		return nil, 0, fmt.Errorf("list mdm profile history: %w", err)
	}
	defer rows.Close()
	out := []MDMProfileChange{}
	for rows.Next() {
		var c MDMProfileChange
		if err := rows.Scan(&c.At, &c.Actor, &c.Action, &c.SHA256, &c.Changes, &c.Identifier, &c.PayloadUUID, &total); err != nil {
			return nil, 0, err
		}
		out = append(out, c)
	}
	return out, total, rows.Err()
}

// MDMProfileVersions maps each payload UUID recorded for an identifier up
// to `until` to the content hashes that carried it (several when a tool
// kept the UUID across edits), whichever library entry held them: before a
// profile could be replaced, a new version was a new entry.
func (s *Store) MDMProfileVersions(ctx context.Context, identifier string, until time.Time) (map[string][]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT payload_uuid, array_agg(DISTINCT sha256) FROM mdm_profile_history
WHERE identifier = $1 AND payload_uuid <> '' AND at <= $2 GROUP BY payload_uuid`, identifier, until)
	if err != nil {
		return nil, fmt.Errorf("mdm profile versions: %w", err)
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var u string
		var shas []string
		if err := rows.Scan(&u, &shas); err != nil {
			return nil, err
		}
		out[u] = shas
	}
	return out, rows.Err()
}

// MDMProfileOnDevice is what is known about one profile on one enrolled
// device: what its last ProfileList said, and the last command about it.
type MDMProfileOnDevice struct {
	UDID, DeviceName, SerialNumber, AgentID string
	// ReportedAt is when the device last answered ProfileList; Installed
	// and PayloadUUID are what it said about the profile then.
	ReportedAt  *time.Time
	Installed   bool
	PayloadUUID string
	// The newest InstallProfile of this library entry or RemoveProfile of
	// its identifier; "" when there was none.
	RequestType, State, RequestedBy string
	CreatedAt, FinishedAt           *time.Time
	ErrorChain                      json.RawMessage
	// AckedSHA256 is the content of the last install the device confirmed
	// before it last answered ProfileList.
	AckedSHA256 string
}

// MDMProfileDevices lists every enrolled device with what is known about
// the profile there.
func (s *Store) MDMProfileDevices(ctx context.Context, profileID, identifier string) ([]MDMProfileOnDevice, error) {
	rows, err := s.pool.Query(ctx, `SELECT d.udid, d.device_name, d.serial_number, d.agent_id, d.profiles_at,
	p.uuid IS NOT NULL, COALESCE(p.uuid, ''),
	COALESCE(c.request_type, ''), COALESCE(c.state, ''), COALESCE(c.requested_by, ''), c.created_at, c.finished_at, COALESCE(c.error_chain, '[]'),
	COALESCE(a.profile_sha256, '')
FROM mdm_devices d
LEFT JOIN LATERAL (SELECT COALESCE(e->>'PayloadUUID', '') AS uuid
	FROM jsonb_array_elements(CASE WHEN jsonb_typeof(d.profiles) = 'array' THEN d.profiles ELSE '[]' END) e
	WHERE e->>'PayloadIdentifier' = $2 LIMIT 1) p ON true
LEFT JOIN LATERAL (SELECT * FROM mdm_commands m WHERE m.udid = d.udid AND m.user_id = '' AND m.state <> 'cancelled'
	AND (m.request_type = 'InstallProfile' AND m.profile_id = $1 OR m.request_type = 'RemoveProfile' AND m.params->>'identifier' = $2)
	ORDER BY m.created_at DESC LIMIT 1) c ON true
LEFT JOIN LATERAL (SELECT m.profile_sha256 FROM mdm_commands m WHERE m.udid = d.udid AND m.user_id = '' AND m.request_type = 'InstallProfile'
	AND m.profile_id = $1 AND m.state = 'acknowledged' AND m.finished_at <= d.profiles_at
	ORDER BY m.finished_at DESC LIMIT 1) a ON true
WHERE d.enrolled ORDER BY lower(d.device_name), d.udid`, profileID, identifier)
	if err != nil {
		return nil, fmt.Errorf("mdm profile devices: %w", err)
	}
	defer rows.Close()
	out := []MDMProfileOnDevice{}
	for rows.Next() {
		var d MDMProfileOnDevice
		if err := rows.Scan(&d.UDID, &d.DeviceName, &d.SerialNumber, &d.AgentID, &d.ReportedAt, &d.Installed, &d.PayloadUUID,
			&d.RequestType, &d.State, &d.RequestedBy, &d.CreatedAt, &d.FinishedAt, &d.ErrorChain, &d.AckedSHA256); err != nil {
			return nil, fmt.Errorf("scan mdm profile device: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) ListMDMProfiles(ctx context.Context) ([]MDMProfile, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, identifier, display_name, description, organization, payload_types, signed,
	length(content), sha256, created_by, created_at, updated_by, updated_at FROM mdm_profiles ORDER BY lower(name)`)
	if err != nil {
		return nil, fmt.Errorf("list mdm profiles: %w", err)
	}
	defer rows.Close()
	out := []MDMProfile{}
	for rows.Next() {
		var p MDMProfile
		if err := rows.Scan(&p.ID, &p.Name, &p.Identifier, &p.DisplayName, &p.Description, &p.Organization, &p.PayloadTypes, &p.Signed,
			&p.Size, &p.SHA256, &p.CreatedBy, &p.CreatedAt, &p.UpdatedBy, &p.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetMDMProfile returns the profile with its content, or nil.
func (s *Store) GetMDMProfile(ctx context.Context, id string) (*MDMProfile, error) {
	var p MDMProfile
	err := s.pool.QueryRow(ctx, `SELECT id, name, identifier, display_name, description, organization, payload_types, signed,
	length(content), sha256, created_by, created_at, updated_by, updated_at, content FROM mdm_profiles WHERE id = $1`, id).Scan(
		&p.ID, &p.Name, &p.Identifier, &p.DisplayName, &p.Description, &p.Organization, &p.PayloadTypes, &p.Signed,
		&p.Size, &p.SHA256, &p.CreatedBy, &p.CreatedAt, &p.UpdatedBy, &p.UpdatedAt, &p.Content)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get mdm profile: %w", err)
	}
	return &p, nil
}

func (s *Store) DeleteMDMProfile(ctx context.Context, id, actor string) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	c := MDMProfileChange{Actor: actor, Action: "deleted"}
	err = tx.QueryRow(ctx, `DELETE FROM mdm_profiles WHERE id = $1 RETURNING identifier, sha256`, id).Scan(&c.Identifier, &c.SHA256)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("delete mdm profile: %w", err)
	}
	if err := addMDMProfileChange(ctx, tx, id, c); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}
