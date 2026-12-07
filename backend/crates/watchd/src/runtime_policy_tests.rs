use super::*;

const POLICY: DevicePolicy = DevicePolicy {
    near_rssi: -60,
    far_rssi: -80,
};
const LOCKED: Session = Session { generation: 1, locked: true };

fn observe(device: &DeviceAuthority, origin: Instant, milliseconds: u64, rssi: i16) -> SignalTransition {
    device.observe(LOCKED, rssi, origin + Duration::from_millis(milliseconds), milliseconds).unwrap()
}

fn ready() -> SubmissionConditions {
    SubmissionConditions { locked: true, provider_ready: true, verified_locked: true,
        credential_configured: true, scanner_running: true }
}

fn at(origin: Instant, milliseconds: u64) -> Instant { origin + Duration::from_millis(milliseconds) }

#[test]
fn nearby_lock_and_repeated_display_wakes_never_create_authority() {
    let origin = Instant::now();
    let initial = observe(&DeviceAuthority::new(POLICY), origin, 0, -40);
    assert_eq!(initial.decision, Decision::None);
    // A display wake keeps a healthy scanner, but contributes no signal or authority.
    let next = observe(&initial.authority, origin, 1000, -40);
    let (_, submit) = SubmissionGate::default().reserve(ready(), next.authority.authorized(at(origin, 1000)));
    assert!(!submit);
    assert!(!next.authority.armed());
    assert_eq!(next.decision, Decision::None);
}

#[test]
fn real_far_then_first_near_after_hours_of_healthy_silence_can_submit_once() {
    let origin = Instant::now();
    let far = observe(&DeviceAuthority::new(POLICY), origin, 1, -80);
    assert!(far.crossed_far);
    assert!(far.authority.rssi(origin + Duration::from_secs(3600)).is_none());
    let returned = observe(&far.authority, origin, 3_600_001, -60);
    assert_eq!(returned.decision, Decision::ReturnUnlock);
    let (reserved, submit) = SubmissionGate::default().reserve(ready(), returned.authority.authorized(at(origin, 3_600_001)));
    assert!(submit);
    // Reserving before IPC means a failed send, another device or a config reload
    // cannot create a second attempt in the same Windows lock cycle.
    let (again, duplicate) = reserved.reserve(ready(), true);
    assert!(!duplicate);
    assert!(again.submitted());
}

#[test]
fn lock_floor_discards_queued_prelock_far_and_adapter_failure_rejects_queue() {
    let origin = Instant::now();
    let floor = origin + Duration::from_millis(100);
    assert!(!accepts_signal(origin, floor, floor, true));
    assert!(!accepts_signal(floor, floor, floor, false));
    assert!(accepts_signal(floor, floor, floor, true));
    assert!(!accepts_signal(floor, floor + SIGNAL_FRESH + Duration::from_millis(1), floor, true));
    assert!(!accepts_signal(floor + Duration::from_millis(1), floor, floor, true));
    let nearby = observe(&DeviceAuthority::new(POLICY), origin, 101, -40);
    assert_eq!(nearby.decision, Decision::None);
    assert!(!nearby.authority.authorized(at(origin, 101)));
}

#[test]
fn failed_scanner_suspend_restart_and_relock_revoke_observed_far() {
    let origin = Instant::now();
    let far = observe(&DeviceAuthority::new(POLICY), origin, 0, -90);
    for revoked in [
        far.authority.invalidate(LOCKED, 1).unwrap(),
        DeviceAuthority::new(POLICY),
        far.authority.invalidate(Session { generation: 2, locked: true }, 1).unwrap(),
    ] {
        let generation = revoked.state.generation().max(1);
        let next = revoked.observe(Session { generation, locked: true }, -40, at(origin, 2), 2).unwrap();
        assert_eq!(next.decision, Decision::None);
        assert!(!next.authority.authorized(at(origin, 2)));
    }
    // If the scanner dies after signal evaluation, the final side-effect gate
    // still rejects the otherwise-valid arrival until invalidation is processed.
    let returned = observe(&far.authority, origin, 1, -40);
    let (_, submit) = SubmissionGate::default().reserve(SubmissionConditions { scanner_running: false, ..ready() },
        returned.authority.authorized(at(origin, 1)));
    assert!(!submit);
}

#[test]
fn out_of_order_callbacks_cannot_invent_a_far_return_after_a_newer_near() {
    let origin = Instant::now();
    let nearby = observe(&DeviceAuthority::new(POLICY), origin, 20, -40);
    let delayed_far = observe(&nearby.authority, origin, 10, -90);
    assert!(!delayed_far.crossed_far);
    assert!(!delayed_far.authority.armed());
    let later = observe(&delayed_far.authority, origin, 21, -40);
    assert!(!later.authority.authorized(at(origin, 21)));
}

#[test]
fn different_devices_keep_thresholds_and_evidence_separate() {
    let origin = Instant::now();
    let first = observe(&DeviceAuthority::new(POLICY), origin, 0, -85);
    let strict_policy = DevicePolicy { near_rssi: -35, far_rssi: -95 };
    let second = observe(&DeviceAuthority::new(strict_policy), origin, 1, -85);
    assert!(first.authority.armed());
    assert!(!second.authority.armed());
    let first_return = observe(&first.authority, origin, 2, -50);
    let second_middle = observe(&second.authority, origin, 2, -50);
    assert!(first_return.authority.authorized(at(origin, 2)));
    assert!(!second_middle.authority.authorized(at(origin, 2)));
    let second_near = observe(&second_middle.authority, origin, 3, -30);
    assert_eq!(second_near.decision, Decision::None);
    assert!(!second_near.authority.authorized(at(origin, 3)));
}

#[test]
fn expired_unsubmitted_arrival_needs_a_fresh_far_crossing() {
    let origin = Instant::now();
    let far = observe(&DeviceAuthority::new(POLICY), origin, 0, -90);
    let returned = observe(&far.authority, origin, 1, -40);
    let (_, submit) = SubmissionGate::default().reserve(SubmissionConditions { provider_ready: false, ..ready() },
        returned.authority.authorized(at(origin, 1)));
    assert!(!submit);
    let (expired, did_expire) = returned.authority.expire_return(at(origin, 2002));
    assert!(did_expire);
    assert!(!expired.armed());
    let nearby = observe(&expired, origin, 2003, -40);
    assert_eq!(nearby.decision, Decision::None);
    assert!(!nearby.authority.authorized(at(origin, 2003)));
    let fresh_far = observe(&nearby.authority, origin, 2004, -90);
    assert!(fresh_far.crossed_far);
    let fresh_return = observe(&fresh_far.authority, origin, 2005, -40);
    assert!(fresh_return.authority.authorized(at(origin, 2005)));
}

#[test]
fn scanner_failure_after_arrival_before_submission_allows_secure_retry() {
    let origin = Instant::now();
    let far = observe(&DeviceAuthority::new(POLICY), origin, 0, -90);
    let returned = observe(&far.authority, origin, 1, -40);
    let failed = returned.authority.invalidate(LOCKED, 2).unwrap();
    let nearby = observe(&failed, origin, 3, -40);
    assert_eq!(nearby.decision, Decision::None);
    assert!(!nearby.authority.authorized(at(origin, 3)));
    let fresh_far = observe(&nearby.authority, origin, 4, -90);
    assert!(fresh_far.crossed_far);
    // A consumed submission is distinct from a failed/unsubmitted arrival.
    let consumed = returned.authority.consume_submission().invalidate(LOCKED, 2).unwrap();
    let after_submission = observe(&consumed, origin, 3, -40);
    assert_eq!(after_submission.decision, Decision::None);
    assert!(!after_submission.authority.authorized(at(origin, 3)));
}

#[test]
fn every_platform_precondition_fails_closed_before_ipc_is_reserved() {
    for unavailable in [
        SubmissionConditions { locked: false, ..ready() },
        SubmissionConditions { provider_ready: false, ..ready() },
        SubmissionConditions { verified_locked: false, ..ready() },
        SubmissionConditions { credential_configured: false, ..ready() },
        SubmissionConditions { scanner_running: false, ..ready() },
    ] {
        let (gate, submit) = SubmissionGate::default().reserve(unavailable, true);
        assert!(!submit);
        assert!(!gate.submitted());
    }
    let (_, no_authority) = SubmissionGate::default().reserve(ready(), false);
    assert!(!no_authority);
}

#[test]
fn ipc_grant_uses_the_earlier_of_signal_freshness_and_return_window() {
    let origin = Instant::now();
    let far = observe(&DeviceAuthority::new(POLICY), origin, 0, -90);
    let arrived = observe(&far.authority, origin, 1, -40);
    let later_near = observe(&arrived.authority, origin, 1000, -40);
    // Default window equals signal freshness: the return at 1 ms bounds it.
    assert_eq!(later_near.authority.authorization_deadline(at(origin, 1000)), Some(at(origin, 2001)));
    let windowed = observe(&far.authority.with_return_window(Duration::from_secs(30)), origin, 1, -40);
    let later = observe(&windowed.authority, origin, 1000, -40);
    assert_eq!(later.authority.authorization_deadline(at(origin, 1000)), Some(at(origin, 1000) + SIGNAL_FRESH));
    let nearby = observe(&DeviceAuthority::new(POLICY), origin, 0, -40);
    assert!(nearby.authority.authorization_deadline(origin).is_none());
}

#[test]
fn return_waits_for_the_logon_ui_within_the_configured_window() {
    let origin = Instant::now();
    let device = DeviceAuthority::new(POLICY).with_return_window(Duration::from_secs(30));
    let far = observe(&device, origin, 0, -90);
    let returned = observe(&far.authority, origin, 1, -40);
    // The logon UI connects 10 s later while the watch keeps advertising nearby.
    let (kept, expired) = returned.authority.expire_return(origin + Duration::from_secs(10));
    assert!(!expired);
    let still_near = observe(&kept, origin, 10_000, -45);
    assert!(still_near.authority.authorized(origin + Duration::from_secs(10)));
    // Seamless: the window counts from the return, however long the watch stays near.
    let (_, gone) = still_near.authority.expire_return(at(origin, 30_002));
    assert!(gone);
}

#[test]
fn held_return_waits_for_input_while_the_watch_stays_near() {
    let origin = Instant::now();
    let device = DeviceAuthority::new(POLICY).with_return_window(Duration::from_secs(30)).with_hold_while_near(true);
    let far = observe(&device, origin, 0, -90);
    let mut current = observe(&far.authority, origin, 1, -40).authority;
    // The user sits down and only touches the mouse two minutes later.
    for second in 1..=120u64 {
        current = observe(&current, origin, second * 1000, -45).authority;
        let (kept, expired) = current.expire_return(at(origin, second * 1000));
        assert!(!expired);
        current = kept;
    }
    assert!(current.authorized(at(origin, 120_000)));
    // Out of range for longer than the window ends it.
    let (_, gone) = current.expire_return(at(origin, 150_001));
    assert!(gone);
    // Crossing the far threshold again also ends it; only a new return authorizes.
    let left = observe(&current, origin, 121_000, -90);
    assert!(left.crossed_far);
    assert!(!left.authority.authorized(at(origin, 121_000)));
}

#[test]
fn input_must_follow_the_return_tick_even_across_wraparound() {
    assert!(!input_after(None, 100));
    assert!(!input_after(Some(100), 100));
    assert!(!input_after(Some(99), 100));
    assert!(input_after(Some(101), 100));
    assert!(input_after(Some(5), u32::MAX - 5));
}

#[test]
fn a_kept_return_needs_a_fresh_near_signal_and_ends_when_leaving_again() {
    let origin = Instant::now();
    let device = DeviceAuthority::new(POLICY).with_return_window(Duration::from_secs(30));
    let far = observe(&device, origin, 0, -90);
    let returned = observe(&far.authority, origin, 1, -40);
    // No advertisement for 10 s: the return is kept but cannot submit on stale distance.
    assert!(!returned.authority.authorized(origin + Duration::from_secs(10)));
    let left = observe(&returned.authority, origin, 5_000, -90);
    assert!(left.crossed_far);
    // Leaving discards the pending return, so nothing remains to expire.
    assert!(!left.authority.expire_return(origin + Duration::from_secs(60)).1);
    // Coming back again is a new return with its own window.
    let back = observe(&left.authority, origin, 6_000, -40);
    assert_eq!(back.decision, Decision::ReturnUnlock);
    assert!(back.authority.authorized(at(origin, 6_000)));
}

const UNLOCKED: Session = Session { generation: 1, locked: false };
const RELOCKED: Session = Session { generation: 2, locked: true };

fn before_lock(device: &DeviceAuthority, origin: Instant, milliseconds: u64, rssi: i16) -> DeviceAuthority {
    device.observe(UNLOCKED, rssi, at(origin, milliseconds), milliseconds).unwrap().authority
}

/// What the daemon does on a new lock: snapshot, revoke, then carry a departure across.
fn lock(device: &DeviceAuthority, trusted: bool, milliseconds: u64) -> DeviceAuthority {
    let departed = device.departed();
    let locked = device.invalidate(RELOCKED, milliseconds).unwrap();
    if departed && trusted { locked.arm_departed() } else { locked }
}

#[test]
fn dynamic_lock_after_the_watch_left_unlocks_on_the_first_return() {
    let origin = Instant::now();
    let left = before_lock(&DeviceAuthority::new(POLICY), origin, 0, -85);
    assert!(left.departed());
    // Dynamic Lock locks about a minute later; no signal arrives while the watch is gone.
    let locked = lock(&left, true, 60_000);
    assert!(locked.armed());
    let returned = locked.observe(RELOCKED, -55, at(origin, 600_000), 600_000).unwrap();
    assert_eq!(returned.decision, Decision::ReturnUnlock);
    assert!(returned.authority.authorized(at(origin, 600_000)));
}

#[test]
fn locking_beside_the_pc_never_arms_from_earlier_departures() {
    let origin = Instant::now();
    let left = before_lock(&DeviceAuthority::new(POLICY), origin, 0, -85);
    let back = before_lock(&left, origin, 1_000, -70);
    assert!(!back.departed());
    let locked = lock(&back, true, 2_000);
    assert!(!locked.armed());
    let near = locked.observe(RELOCKED, -50, at(origin, 3_000), 3_000).unwrap();
    assert_eq!(near.decision, Decision::None);

    let nearby = lock(&before_lock(&DeviceAuthority::new(POLICY), origin, 0, -45), true, 1_000);
    assert!(!nearby.armed());
    assert!(!lock(&DeviceAuthority::new(POLICY), true, 1_000).armed());
}

#[test]
fn a_departure_is_void_when_the_scanner_or_settings_changed_at_the_lock() {
    let origin = Instant::now();
    let left = before_lock(&DeviceAuthority::new(POLICY), origin, 0, -85);
    assert!(!lock(&left, false, 60_000).armed());
    // A revocation before the lock clears the remembered signal itself.
    let revoked = left.invalidate(UNLOCKED, 30_000).unwrap();
    assert!(!revoked.departed());
    assert!(!lock(&revoked, true, 60_000).armed());
}

#[test]
fn lock_cause_prefers_recent_input_then_display_off_then_dynamic_lock() {
    let s = Duration::from_secs;
    assert_eq!(lock_cause(Some(s(1)), Some(s(1)), true), LockCause::Manual);
    assert_eq!(lock_cause(Some(s(3)), None, true), LockCause::Manual);
    assert_eq!(lock_cause(Some(s(4)), Some(s(5)), true), LockCause::DisplayOff);
    assert_eq!(lock_cause(Some(s(4)), Some(s(6)), false), LockCause::Unknown);
    assert_eq!(lock_cause(Some(s(20)), Some(s(60)), true), LockCause::DynamicLock);
    assert_eq!(lock_cause(Some(s(19)), None, true), LockCause::Unknown);
    assert_eq!(lock_cause(Some(s(600)), None, false), LockCause::Unknown);
    assert_eq!(lock_cause(None, None, true), LockCause::Unknown);
}

#[test]
fn blockers_name_each_failed_condition() {
    assert!(ready().blockers().is_empty());
    let waiting = SubmissionConditions { provider_ready: false, credential_configured: false, ..ready() };
    assert_eq!(waiting.blockers(), vec!["登录界面组件未连接", "没有保存账户密码"]);
}

#[test]
fn the_lid_switch_is_off_by_default_and_changes_nothing_while_off() {
    let default: crate::registry::Settings = serde_json::from_str("{}").unwrap();
    assert!(!default.scan_with_lid_closed);
    // Off: closing the lid stops scanning, as in every earlier version.
    assert!(lid_close_stops_scanning(default.scan_with_lid_closed));
    assert!(!lid_close_stops_scanning(true));
    // Saving without flipping it, or flipping it with the lid open, leaves scanning alone.
    for lid_closed in [false, true] {
        assert_eq!(lid_switch_change(lid_closed, false, false), None);
        assert_eq!(lid_switch_change(lid_closed, true, true), None);
    }
    assert_eq!(lid_switch_change(false, false, true), None);
    assert_eq!(lid_switch_change(false, true, false), None);
    // Flipped while the lid is shut: applies at once.
    assert_eq!(lid_switch_change(true, false, true), Some(true));
    assert_eq!(lid_switch_change(true, true, false), Some(false));
}

#[test]
fn hysteresis_band_packet_after_window_does_not_snap_held_return_back_to_start() {
    let origin = Instant::now();
    let device = DeviceAuthority::new(POLICY).with_return_window(Duration::from_secs(30)).with_hold_while_near(true);
    let far = observe(&device, origin, 0, -90);
    let returned = observe(&far.authority, origin, 1, -45).authority;
    let still_near = observe(&returned, origin, 25_000, -50).authority;
    // A single hysteresis-band packet (-65 dBm) after 30s must not snap the anchor back to t=1ms.
    let dipped = observe(&still_near, origin, 32_000, -65).authority;
    let (kept, expired) = dipped.expire_return(at(origin, 32_000));
    assert!(!expired);
    let back_near = observe(&kept, origin, 33_000, -50).authority;
    assert!(back_near.authorized(at(origin, 33_000)));
    // Missing near signals for longer than the return window still expires it.
    let (_, gone) = back_near.expire_return(at(origin, 63_001));
    assert!(gone);
    // Crossing the far threshold ends it immediately.
    let left = observe(&back_near, origin, 34_000, -85).authority;
    assert!(left.return_at().is_none());
}

#[test]
fn scanner_starvation_respects_armed_absence_until_user_return_cue_times_out() {
    let s = Duration::from_secs;
    assert!(!scanner_starved(s(59), false, None));
    assert!(scanner_starved(s(60), false, None));
    // While holding armed evidence (user walked away), silence alone must not drop it.
    assert!(!scanner_starved(s(3600), true, None));
    assert!(!scanner_starved(s(3600), true, Some(s(5))));
    assert!(scanner_starved(s(3600), true, Some(s(6))));
}

#[test]
fn console_hello_input_handles_multi_week_uptime_and_u32_wraparound() {
    let origin = Instant::now();
    let return_at = origin + Duration::from_secs(100);
    let now = return_at + Duration::from_secs(5);
    assert!(!monotonic_input_after(Some(return_at), return_at));
    assert!(monotonic_input_after(Some(return_at + Duration::from_millis(1)), return_at));
    assert!(!monotonic_input_after(Some(origin + Duration::from_secs(99)), return_at));
    // Input 2s ago (within 5s since return) across u32 wraparound.
    let now_tick = 1_000u32;
    let input_tick = now_tick.wrapping_sub(2_000);
    assert!(console_hello_input_after_return(now, return_at, now_tick, input_tick));
    // Stale input from 26 days ago (> 2^31 ms) must NOT look newer than return_at.
    let stale_tick = now_tick.wrapping_sub(26 * 24 * 3600 * 1000);
    assert!(!console_hello_input_after_return(now, return_at, now_tick, stale_tick));
    // Input 6s ago (before return_at) must not qualify.
    assert!(!console_hello_input_after_return(now, return_at, now_tick, now_tick.wrapping_sub(6_000)));
}

#[test]
fn multi_day_simulation_preserves_all_unlock_invariants_across_50_days() {
    let origin = Instant::now();
    let day = |days: u64| days * 24 * 3600 * 1000;
    let window = Duration::from_secs(30);

    // Day 0 -> Day 15: staying near or inside hysteresis band while locked never authorizes,
    // even across idle scanner rebuilds.
    let mut seamless = DeviceAuthority::new(POLICY).with_return_window(window).with_hold_while_near(false);
    let mut gen = 1u64;
    let locked_at = |g| Session { generation: g, locked: true };
    let unlocked_at = |g| Session { generation: g, locked: false };

    let mut ms = day(0);
    for step in 0..10u64 {
        ms += 3_600_000;
        let rssi = if step % 2 == 0 { -50 } else { -72 };
        let tr = seamless.observe(locked_at(gen), rssi, at(origin, ms), ms).unwrap();
        seamless = tr.authority;
        assert_eq!(tr.decision, Decision::None);
        assert!(!seamless.authorized(at(origin, ms)));
        assert!(!seamless.armed());
    }
    // Idle scanner rebuild after 60s of zero BLE traffic while not holding absence evidence.
    assert!(scanner_starved(Duration::from_secs(60),
        holding_absence_evidence(true, seamless.armed() || seamless.return_at().is_some(), seamless.departed()),
        None));
    seamless = seamless.invalidate(locked_at(gen), ms + 1).unwrap();
    let tr = seamless.observe(locked_at(gen), -48, at(origin, ms + 2_000), ms + 2_000).unwrap();
    seamless = tr.authority;
    assert_eq!(tr.decision, Decision::None);

    // Day 15: dynamic/idle lock in a quiet room (>60s silence after leaving, then 8h overnight) + seamless return.
    ms = day(15);
    gen += 1;
    let left_unlocked = seamless.observe(unlocked_at(gen), -85, at(origin, ms), ms).unwrap().authority;
    assert!(left_unlocked.departed());
    // 5 minutes of radio silence in a quiet room before Dynamic Lock engages must preserve departed evidence.
    let quiet_room_holding = holding_absence_evidence(false, false, left_unlocked.departed());
    assert!(quiet_room_holding);
    assert!(!scanner_starved(Duration::from_secs(300), quiet_room_holding, None));
    // Dynamic Lock engages at +300s and carries departure across; overnight 8h silence still keeps armed.
    ms += 300_000;
    gen += 1;
    let armed = left_unlocked.invalidate(locked_at(gen), ms).unwrap().arm_departed();
    assert!(armed.armed());
    let locked_holding = holding_absence_evidence(true, armed.armed() || armed.return_at().is_some(), armed.departed());
    assert!(!scanner_starved(Duration::from_secs(8 * 3600), locked_holding, None));
    // Seamless return after 8h unlocks at once, expires after 30s if not submitted, and allows only once per lock.
    ms += 8 * 3600 * 1000;
    let returned = armed.observe(locked_at(gen), -52, at(origin, ms), ms).unwrap();
    assert_eq!(returned.decision, Decision::ReturnUnlock);
    assert!(returned.authority.authorized(at(origin, ms)));
    // With seamless unlock on (hold_while_near=false), staying near >30s without LogonUI still respects return_window.
    let still_near_later = returned.authority.observe(locked_at(gen), -50, at(origin, ms + 31_000), ms + 31_000).unwrap().authority;
    let (_, expired_seamless) = still_near_later.expire_return(at(origin, ms + 31_000));
    assert!(expired_seamless);
    // Fresh leave + return submits once and cannot submit twice in the same lock cycle.
    let re_armed = still_near_later.observe(locked_at(gen), -88, at(origin, ms + 32_000), ms + 32_000).unwrap().authority;
    let second_ret = re_armed.observe(locked_at(gen), -49, at(origin, ms + 33_000), ms + 33_000).unwrap();
    assert_eq!(second_ret.decision, Decision::ReturnUnlock);
    let (gate, submit1) = SubmissionGate::default().reserve(ready(), second_ret.authority.authorized(at(origin, ms + 33_000)));
    assert!(submit1);
    let consumed = second_ret.authority.consume_submission();
    let (_, submit2) = gate.reserve(ready(), consumed.authorized(at(origin, ms + 33_100)));
    assert!(!submit2);

    // Day 26 (> 2^31 ms) & Day 50 (> 2^32 ms): manual-input mode (hold_while_near = true).
    for milestone_day in [26u64, 50u64] {
        ms = day(milestone_day);
        gen += 1;
        let manual = DeviceAuthority::new(POLICY).with_return_window(window).with_hold_while_near(true);
        let far = manual.observe(locked_at(gen), -86, at(origin, ms), ms).unwrap().authority;
        ms += 600_000;
        let ret = far.observe(locked_at(gen), -50, at(origin, ms), ms).unwrap();
        assert_eq!(ret.decision, Decision::ReturnUnlock);
        let ret_at = ret.authority.return_at().unwrap();
        // Stale input from 26 days ago (simulated with GetTickCount wrapping) or prior input cannot unlock.
        let now_tick = (ms as u32).wrapping_add(500);
        let stale_tick = now_tick.wrapping_sub(26 * 24 * 3600 * 1000);
        assert!(!console_hello_input_after_return(at(origin, ms + 500), ret_at, now_tick, stale_tick));
        assert!(!monotonic_input_after(Some(at(origin, ms - 10)), ret_at));
        // Staying near for 5 minutes with hysteresis dips (-68 dBm) keeps return alive for input.
        let mut cur = ret.authority;
        for sec in 1..=300u64 {
            let t = ms + sec * 1_000;
            let rssi = if sec % 35 == 0 { -68 } else { -50 };
            cur = cur.observe(locked_at(gen), rssi, at(origin, t), t).unwrap().authority;
            let (kept, exp) = cur.expire_return(at(origin, t));
            assert!(!exp);
            cur = kept;
        }
        let input_at = Some(at(origin, ms + 300_500));
        assert!(cur.authorized(at(origin, ms + 300_500)));
        assert!(monotonic_input_after(input_at, cur.return_at().unwrap()));
    }

    // Starved scanner while armed: a return cue (wake/input/hello) triggers rebuild after 6s so re-walk recovers.
    assert!(!scanner_starved(Duration::from_secs(7200), true, Some(Duration::from_secs(5))));
    assert!(scanner_starved(Duration::from_secs(7200), true, Some(Duration::from_secs(6))));
}
