import asyncio
import importlib.util
import logging
import os
import re
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

logger = logging.getLogger("PostgresAdapter")

# Lazy-loaded only when DATABASE_URL points to PostgreSQL (saves RAM on SQLite deployments)
asyncpg: Any = None


def is_postgres_url(url: Optional[str]) -> bool:
    """Return True if URL points to a PostgreSQL connection string."""
    if not url or not isinstance(url, str):
        return False
    low = url.strip().lower()
    return low.startswith("postgresql://") or low.startswith("postgres://")


def parse_pg_dsn_and_ssl(url: str) -> Tuple[str, Any]:
    """Normalize Heroku/Render Postgres URLs and extract SSL options cleanly."""
    clean_url = url.strip()
    if clean_url.startswith("postgres://"):
        clean_url = "postgresql://" + clean_url[len("postgres://"):]

    parsed = urlparse(clean_url)
    query_items = dict(parse_qsl(parsed.query, keep_blank_values=True))
    sslmode = str(query_items.pop("sslmode", "") or "").lower()
    ssl_flag = str(query_items.pop("ssl", "") or "").lower()

    ssl_opt: Any = None
    if sslmode in ("require", "verify-ca", "verify-full") or ssl_flag in ("true", "1", "require"):
        if sslmode == "require" or ssl_flag == "require":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ssl_opt = ctx
        else:
            ssl_opt = ssl.create_default_context()
    elif "render.com" in (parsed.hostname or "").lower() or "neon.tech" in (parsed.hostname or "").lower() or "supabase.co" in (parsed.hostname or "").lower():
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ssl_opt = ctx

    new_query = urlencode(query_items)
    normalized_dsn = urlunparse(parsed._replace(query=new_query))
    return normalized_dsn, ssl_opt


# Complete PostgreSQL DDL mirroring SQLite schema with 64-bit BIGINT Telegram IDs,
# BIGSERIAL keys, SMALLINT 0/1 flags, no duplicate idx_intercepted_grp_msg index,
# partial Ghost Vault indexes, and multi-million historical checkpoint columns.
PG_SCHEMA_STATEMENTS: List[str] = [
    """
    CREATE TABLE IF NOT EXISTS banned_users (
        user_id BIGINT NOT NULL,
        username TEXT,
        first_name TEXT,
        group_id BIGINT NOT NULL,
        group_name TEXT,
        action TEXT DEFAULT 'ban',
        reason TEXT,
        duration INTEGER DEFAULT 0,
        banned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        success SMALLINT,
        PRIMARY KEY (user_id, group_id, action)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS sessions (
        session_id TEXT PRIMARY KEY,
        group_id BIGINT,
        group_name TEXT,
        action TEXT DEFAULT 'ban',
        total_members INTEGER,
        processed INTEGER DEFAULT 0,
        success_count INTEGER DEFAULT 0,
        failed_count INTEGER DEFAULT 0,
        status TEXT,
        mode TEXT,
        started_at TIMESTAMP,
        updated_at TIMESTAMP,
        completed_at TIMESTAMP
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS whitelist (
        user_id BIGINT PRIMARY KEY,
        username TEXT,
        note TEXT,
        added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS warnings (
        user_id BIGINT NOT NULL,
        group_id BIGINT NOT NULL,
        reason TEXT,
        strikes INTEGER DEFAULT 1,
        last_warned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (user_id, group_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS scraped_leads (
        user_id BIGINT PRIMARY KEY,
        username TEXT,
        full_name TEXT,
        is_premium SMALLINT,
        last_seen TEXT,
        source_group_id BIGINT,
        source_group_title TEXT,
        scraped_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        id BIGSERIAL PRIMARY KEY,
        group_id BIGINT,
        level TEXT,
        message TEXT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log(timestamp DESC);",
    "CREATE INDEX IF NOT EXISTS idx_audit_log_grp ON audit_log(group_id);",
    """
    CREATE TABLE IF NOT EXISTS defcon_config (
        group_id BIGINT PRIMARY KEY,
        level INTEGER DEFAULT 5,
        slowmode_seconds INTEGER DEFAULT 0,
        auto_captcha SMALLINT DEFAULT 0,
        auto_kick_spammers SMALLINT DEFAULT 1,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS ai_threat_logs (
        id BIGSERIAL PRIMARY KEY,
        group_id BIGINT,
        user_id BIGINT,
        username TEXT,
        threat_type TEXT,
        confidence INTEGER DEFAULT 95,
        reason TEXT,
        action_taken TEXT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS broadcast_campaigns (
        id TEXT PRIMARY KEY,
        title TEXT,
        group_id BIGINT,
        message_template TEXT,
        total_targets INTEGER DEFAULT 0,
        sent_count INTEGER DEFAULT 0,
        failed_count INTEGER DEFAULT 0,
        status TEXT DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        completed_at TIMESTAMP
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS activity_analytics (
        group_id BIGINT NOT NULL,
        hour INTEGER NOT NULL,
        day INTEGER NOT NULL,
        message_count BIGINT DEFAULT 0,
        PRIMARY KEY (group_id, hour, day)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS intercepted_messages (
        id BIGSERIAL PRIMARY KEY,
        group_id BIGINT NOT NULL,
        group_title TEXT,
        message_id BIGINT NOT NULL,
        user_id BIGINT,
        full_name TEXT,
        username TEXT,
        text TEXT,
        media_type TEXT,
        media_path TEXT,
        file_name TEXT,
        file_size BIGINT DEFAULT 0,
        file_hash TEXT,
        is_deleted SMALLINT DEFAULT 0,
        is_edited SMALLINT DEFAULT 0,
        original_text TEXT,
        date_sent TIMESTAMP,
        date_deleted TIMESTAMP,
        date_edited TIMESTAMP,
        event_type TEXT DEFAULT 'message',
        ingestion_timestamp TIMESTAMP,
        processing_status TEXT DEFAULT 'completed',
        processing_result TEXT DEFAULT 'ok',
        reply_to_msg_id BIGINT,
        raw_metadata TEXT DEFAULT '{}',
        UNIQUE (group_id, message_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_intercepted_user ON intercepted_messages(user_id);",
    "CREATE INDEX IF NOT EXISTS idx_intercepted_sent ON intercepted_messages(date_sent);",
    "CREATE INDEX IF NOT EXISTS idx_intercepted_grp_date ON intercepted_messages(group_id, date_sent);",
    "CREATE INDEX IF NOT EXISTS idx_intercepted_deleted ON intercepted_messages(group_id, id) WHERE is_deleted = 1;",
    "CREATE INDEX IF NOT EXISTS idx_intercepted_edited ON intercepted_messages(group_id, id) WHERE is_edited = 1;",
    """
    CREATE TABLE IF NOT EXISTS message_ingestion_audit (
        id BIGSERIAL PRIMARY KEY,
        event_type TEXT,
        group_id BIGINT,
        group_title TEXT,
        message_id BIGINT,
        status TEXT,
        detail TEXT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_ingestion_audit_grp_msg ON message_ingestion_audit(group_id, message_id);",
    """
    CREATE TABLE IF NOT EXISTS message_ingestion_checkpoints (
        group_id BIGINT PRIMARY KEY,
        last_message_id BIGINT DEFAULT 0,
        last_event_timestamp TIMESTAMP,
        last_ingestion_timestamp TIMESTAMP,
        total_ingested BIGINT DEFAULT 0,
        failed_count BIGINT DEFAULT 0,
        backlog_estimate BIGINT DEFAULT 0,
        known_coverage_gaps TEXT DEFAULT '[]'
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS ingestion_forensic_events (
        id BIGSERIAL PRIMARY KEY,
        process_id BIGINT DEFAULT 0,
        process_started_at TIMESTAMP,
        worker_id TEXT DEFAULT '',
        client_instance_id TEXT DEFAULT '',
        mtproto_session_id TEXT DEFAULT '',
        event_type TEXT NOT NULL,
        failure_class TEXT DEFAULT '',
        connection_state TEXT DEFAULT '',
        exception_class TEXT DEFAULT '',
        error_message TEXT DEFAULT '',
        reconnect_attempt INTEGER DEFAULT 0,
        reconnect_result TEXT DEFAULT '',
        queue_size INTEGER DEFAULT 0,
        processing_state TEXT DEFAULT '',
        metadata TEXT DEFAULT '{}',
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_forensic_events_ts ON ingestion_forensic_events(timestamp DESC);",
    "CREATE INDEX IF NOT EXISTS idx_forensic_events_type ON ingestion_forensic_events(event_type);",
    """
    CREATE TABLE IF NOT EXISTS historical_group_cursors (
        group_id BIGINT PRIMARY KEY,
        group_title TEXT,
        cursor_offset_id BIGINT DEFAULT 0,
        highest_msg_id BIGINT DEFAULT 0,
        lowest_msg_id BIGINT DEFAULT 0,
        total_available BIGINT DEFAULT 0,
        retrieved_count BIGINT DEFAULT 0,
        persisted_count BIGINT DEFAULT 0,
        analysed_count BIGINT DEFAULT 0,
        failed_count BIGINT DEFAULT 0,
        skipped_count BIGINT DEFAULT 0,
        last_successful_at TIMESTAMP,
        scan_status TEXT DEFAULT 'IDLE',
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS surveillance_watchlists (
        id BIGSERIAL PRIMARY KEY,
        target_type TEXT,
        value TEXT,
        note TEXT,
        alert_count INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        is_active SMALLINT DEFAULT 1,
        updated_at TIMESTAMP,
        UNIQUE (target_type, value)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS surveillance_alerts (
        id BIGSERIAL PRIMARY KEY,
        watchlist_id BIGINT,
        target_type TEXT,
        trigger_val TEXT,
        group_id BIGINT,
        group_title TEXT,
        user_id BIGINT,
        full_name TEXT,
        username TEXT,
        message_text TEXT,
        action_context TEXT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        message_id BIGINT DEFAULT 0,
        is_acknowledged SMALLINT DEFAULT 0,
        detected_at TIMESTAMP
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_surv_alerts_idempotency ON surveillance_alerts (watchlist_id, group_id, message_id);",
    "CREATE INDEX IF NOT EXISTS idx_surv_alerts_ts ON surveillance_alerts (timestamp DESC);",
    """
    CREATE TABLE IF NOT EXISTS user_cross_profiles (
        user_id BIGINT PRIMARY KEY,
        first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        current_name TEXT,
        current_username TEXT,
        name_history TEXT DEFAULT '[]',
        username_history TEXT DEFAULT '[]',
        spotted_groups TEXT DEFAULT '[]',
        message_count BIGINT DEFAULT 0,
        vc_participations INTEGER DEFAULT 0,
        is_premium SMALLINT DEFAULT 0,
        is_verified SMALLINT DEFAULT 0,
        phone TEXT DEFAULT ''
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS vc_talker_telemetry (
        id BIGSERIAL PRIMARY KEY,
        group_id BIGINT,
        call_id TEXT,
        user_id BIGINT,
        full_name TEXT,
        username TEXT,
        total_spoke_sec DOUBLE PRECISION DEFAULT 0,
        last_spoke_at TIMESTAMP,
        UNIQUE (group_id, call_id, user_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS vc_recordings (
        id TEXT PRIMARY KEY,
        group_id BIGINT NOT NULL,
        group_title TEXT,
        call_id TEXT,
        call_title TEXT,
        started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        paused_at TIMESTAMP,
        resumed_at TIMESTAMP,
        stopped_at TIMESTAMP,
        duration_sec DOUBLE PRECISION DEFAULT 0,
        file_path TEXT,
        file_size_bytes BIGINT DEFAULT 0,
        media_format TEXT DEFAULT 'audio/mp3',
        state TEXT DEFAULT 'RECORDING',
        destination TEXT DEFAULT 'me',
        telegram_message_id BIGINT,
        error_message TEXT,
        upload_attempts INTEGER DEFAULT 0,
        last_upload_attempt TIMESTAMP,
        metadata_json TEXT DEFAULT '{}'
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_vc_rec_grp ON vc_recordings(group_id);",
    "CREATE INDEX IF NOT EXISTS idx_vc_rec_state ON vc_recordings(state);",
    """
    CREATE TABLE IF NOT EXISTS extracted_entities (
        id BIGSERIAL PRIMARY KEY,
        group_id BIGINT,
        group_title TEXT,
        message_id BIGINT,
        sender_id BIGINT,
        sender_name TEXT,
        entity_type TEXT,
        entity_value TEXT,
        context TEXT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_entities_type ON extracted_entities(entity_type);",
    "CREATE INDEX IF NOT EXISTS idx_entities_val ON extracted_entities(entity_value);",
    "CREATE INDEX IF NOT EXISTS idx_entities_grp ON extracted_entities(group_id);",
    """
    CREATE TABLE IF NOT EXISTS interaction_network (
        id BIGSERIAL PRIMARY KEY,
        group_id BIGINT,
        source_user_id BIGINT,
        source_name TEXT,
        target_user_id BIGINT,
        target_name TEXT,
        interaction_type TEXT,
        message_id BIGINT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_inter_grp ON interaction_network(group_id);",
    "CREATE INDEX IF NOT EXISTS idx_inter_src ON interaction_network(source_user_id);",
    "CREATE INDEX IF NOT EXISTS idx_inter_tgt ON interaction_network(target_user_id);",
    """
    CREATE TABLE IF NOT EXISTS siphon_rules (
        id BIGSERIAL PRIMARY KEY,
        rule_name TEXT,
        match_type TEXT,
        match_value TEXT,
        destination TEXT DEFAULT 'me',
        is_active SMALLINT DEFAULT 1,
        siphoned_count INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS siphon_logs (
        id BIGSERIAL PRIMARY KEY,
        rule_id BIGINT,
        rule_name TEXT,
        group_id BIGINT,
        group_title TEXT,
        sender_name TEXT,
        matched_text TEXT,
        destination TEXT DEFAULT 'me',
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS operator_clearances (
        id BIGSERIAL PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        pin_hash TEXT NOT NULL,
        role TEXT DEFAULT 'operator',
        status TEXT DEFAULT 'active',
        assigned_by TEXT DEFAULT 'system',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS security_audit_logs (
        id BIGSERIAL PRIMARY KEY,
        event_type TEXT NOT NULL,
        username TEXT,
        client_ip TEXT,
        detail TEXT,
        severity TEXT DEFAULT 'INFO',
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_sec_audit_ts ON security_audit_logs(timestamp DESC);",
    """
    CREATE TABLE IF NOT EXISTS web_sessions (
        token TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'operator',
        expires DOUBLE PRECISION NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        client_ip TEXT,
        user_agent TEXT
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_web_sessions_expires ON web_sessions(expires);",
    """
    CREATE TABLE IF NOT EXISTS group_member_reputation (
        group_id BIGINT NOT NULL,
        user_id BIGINT NOT NULL,
        username TEXT,
        full_name TEXT,
        message_count BIGINT DEFAULT 0,
        media_count BIGINT DEFAULT 0,
        reactions_received BIGINT DEFAULT 0,
        replies_received BIGINT DEFAULT 0,
        first_seen TIMESTAMP,
        last_seen TIMESTAMP,
        avg_message_len DOUBLE PRECISION DEFAULT 0,
        reputation_score INTEGER DEFAULT 50,
        reputation_tier TEXT DEFAULT 'NEUTRAL CITIZEN',
        reputation_color TEXT DEFAULT '#38bdf8',
        risk_flags TEXT DEFAULT '[]',
        is_premium SMALLINT DEFAULT 0,
        is_verified SMALLINT DEFAULT 0,
        has_photo SMALLINT DEFAULT 1,
        is_bot SMALLINT DEFAULT 0,
        last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        hourly_activity TEXT DEFAULT '[]',
        persona_archetype TEXT DEFAULT 'CITIZEN',
        top_associates TEXT DEFAULT '[]',
        PRIMARY KEY (group_id, user_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_gmr_rep ON group_member_reputation(group_id, reputation_score DESC);",
    "CREATE INDEX IF NOT EXISTS idx_gmr_msg ON group_member_reputation(group_id, message_count DESC);",
    "CREATE INDEX IF NOT EXISTS idx_gmr_user ON group_member_reputation(user_id);",
    """
    CREATE TABLE IF NOT EXISTS scan_jobs (
        job_id TEXT PRIMARY KEY,
        job_type TEXT DEFAULT 'reputation_scan',
        target_id BIGINT NOT NULL,
        target_title TEXT,
        requested_limit BIGINT DEFAULT 100000,
        batch_size INTEGER DEFAULT 500,
        speed_mode TEXT DEFAULT 'turbo',
        processed_count BIGINT DEFAULT 0,
        total_available BIGINT DEFAULT 0,
        percent DOUBLE PRECISION DEFAULT 0.0,
        speed DOUBLE PRECISION DEFAULT 0.0,
        eta_seconds BIGINT DEFAULT 0,
        unique_members BIGINT DEFAULT 0,
        status TEXT DEFAULT 'IDLE',
        started_at TIMESTAMP,
        completed_at TIMESTAMP,
        heartbeat_at TIMESTAMP,
        error_info TEXT,
        cancellation_status TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        phase TEXT DEFAULT 'IDLE',
        cursor_offset_id BIGINT DEFAULT 0,
        min_msg_id BIGINT DEFAULT 0,
        max_msg_id BIGINT DEFAULT 0,
        last_committed_batch BIGINT DEFAULT 0,
        retrieved_count BIGINT DEFAULT 0,
        persisted_count BIGINT DEFAULT 0,
        analysed_count BIGINT DEFAULT 0,
        pending_analysis_count BIGINT DEFAULT 0,
        failed_count BIGINT DEFAULT 0,
        skipped_count BIGINT DEFAULT 0,
        retry_count INTEGER DEFAULT 0,
        last_checkpoint_at TIMESTAMP,
        analysis_cursor_id BIGINT DEFAULT 0,
        target_known SMALLINT DEFAULT 0,
        recovery_info TEXT DEFAULT '{}'
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_scan_jobs_target ON scan_jobs(target_id, status);",
    "CREATE INDEX IF NOT EXISTS idx_scan_jobs_status ON scan_jobs(status);",
    """
    CREATE TABLE IF NOT EXISTS scan_job_failures (
        id BIGSERIAL PRIMARY KEY,
        job_id TEXT NOT NULL,
        group_id BIGINT NOT NULL,
        message_id BIGINT DEFAULT 0,
        stage TEXT DEFAULT 'retrieval',
        error_message TEXT,
        retry_count INTEGER DEFAULT 0,
        resolved SMALLINT DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_scan_fail_job ON scan_job_failures(job_id, resolved);",
    """
    CREATE TABLE IF NOT EXISTS recon_schedules (
        id BIGSERIAL PRIMARY KEY,
        group_id BIGINT UNIQUE NOT NULL,
        group_title TEXT,
        is_enabled SMALLINT DEFAULT 0,
        schedule_time TEXT DEFAULT '04:00',
        timezone TEXT DEFAULT 'UTC',
        frequency TEXT DEFAULT 'daily',
        target_limit BIGINT DEFAULT 100000,
        last_run_at TIMESTAMP,
        last_run_status TEXT,
        last_run_job_id TEXT,
        last_run_slot TEXT,
        next_run_at TIMESTAMP,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_recon_sched_enabled ON recon_schedules(is_enabled, next_run_at);",
    "CREATE INDEX IF NOT EXISTS idx_recon_sched_gid ON recon_schedules(group_id);",
    """
    CREATE TABLE IF NOT EXISTS recon_schedule_executions (
        execution_id TEXT PRIMARY KEY,
        schedule_id BIGINT,
        group_id BIGINT NOT NULL,
        group_title TEXT,
        job_id TEXT,
        scheduled_time TIMESTAMP,
        actual_start_time TIMESTAMP,
        completion_time TIMESTAMP,
        execution_type TEXT DEFAULT 'scheduled',
        messages_fetched BIGINT DEFAULT 0,
        messages_processed BIGINT DEFAULT 0,
        unique_members_profiled BIGINT DEFAULT 0,
        failed_messages BIGINT DEFAULT 0,
        execution_duration_sec DOUBLE PRECISION DEFAULT 0.0,
        final_status TEXT DEFAULT 'SCHEDULED',
        error_details TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_recon_exec_sched ON recon_schedule_executions(schedule_id);",
    "CREATE INDEX IF NOT EXISTS idx_recon_exec_gid ON recon_schedule_executions(group_id);",
    "CREATE INDEX IF NOT EXISTS idx_recon_exec_status ON recon_schedule_executions(final_status);",
    "CREATE INDEX IF NOT EXISTS idx_recon_exec_created ON recon_schedule_executions(created_at DESC);",
    """
    CREATE TABLE IF NOT EXISTS siphon_collection_jobs (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        group_id BIGINT NOT NULL,
        group_title TEXT,
        scope_limit BIGINT DEFAULT 1000,
        date_since TEXT,
        message_types TEXT DEFAULT 'all',
        status TEXT DEFAULT 'pending',
        collected_count BIGINT DEFAULT 0,
        processed_count BIGINT DEFAULT 0,
        pending_count BIGINT DEFAULT 0,
        failed_count BIGINT DEFAULT 0,
        error_message TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        completed_at TIMESTAMP
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_siphon_jobs_gid ON siphon_collection_jobs(group_id);",
    "CREATE INDEX IF NOT EXISTS idx_siphon_jobs_status ON siphon_collection_jobs(status);",
    """
    CREATE TABLE IF NOT EXISTS siphon_collected_records (
        id BIGSERIAL PRIMARY KEY,
        job_id TEXT NOT NULL,
        group_id BIGINT NOT NULL,
        group_title TEXT,
        message_id BIGINT NOT NULL,
        sender_id BIGINT,
        sender_name TEXT,
        sender_username TEXT,
        message_text TEXT,
        message_type TEXT DEFAULT 'text',
        collected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        processed_status TEXT DEFAULT 'processed',
        UNIQUE (group_id, message_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_siphon_rec_job ON siphon_collected_records(job_id);",
    "CREATE INDEX IF NOT EXISTS idx_siphon_rec_gid ON siphon_collected_records(group_id);",
    "CREATE INDEX IF NOT EXISTS idx_siphon_rec_sender ON siphon_collected_records(sender_id);",
    "CREATE INDEX IF NOT EXISTS idx_siphon_rec_type ON siphon_collected_records(message_type);",
    """
    CREATE TABLE IF NOT EXISTS multi_group_dispatch_jobs (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        message_text TEXT NOT NULL,
        media_path TEXT,
        batch_size INTEGER DEFAULT 5,
        sending_interval_sec DOUBLE PRECISION DEFAULT 3.0,
        total_targets INTEGER DEFAULT 0,
        successful_count INTEGER DEFAULT 0,
        failed_count INTEGER DEFAULT 0,
        pending_count INTEGER DEFAULT 0,
        status TEXT DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        completed_at TIMESTAMP
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_dispatch_jobs_status ON multi_group_dispatch_jobs(status);",
    """
    CREATE TABLE IF NOT EXISTS multi_group_dispatch_deliveries (
        id BIGSERIAL PRIMARY KEY,
        job_id TEXT NOT NULL,
        group_id BIGINT NOT NULL,
        group_title TEXT,
        status TEXT DEFAULT 'pending',
        message_id BIGINT,
        error_message TEXT,
        attempt_count INTEGER DEFAULT 0,
        delivered_at TIMESTAMP,
        UNIQUE (job_id, group_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_dispatch_deliv_job ON multi_group_dispatch_deliveries(job_id);",
    "CREATE INDEX IF NOT EXISTS idx_dispatch_deliv_status ON multi_group_dispatch_deliveries(status);",
    """
    CREATE TABLE IF NOT EXISTS threat_intel_indicators (
        id BIGSERIAL PRIMARY KEY,
        indicator_type TEXT NOT NULL,
        indicator_value TEXT NOT NULL,
        group_id BIGINT NOT NULL,
        group_title TEXT,
        message_id BIGINT,
        sender_id BIGINT,
        sender_name TEXT,
        severity TEXT DEFAULT 'MEDIUM',
        context TEXT,
        is_acknowledged SMALLINT DEFAULT 0,
        acknowledged_by TEXT,
        acknowledged_at TIMESTAMP,
        first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        occurrence_count INTEGER DEFAULT 1,
        UNIQUE (indicator_type, indicator_value, group_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_threat_ind_type ON threat_intel_indicators(indicator_type);",
    "CREATE INDEX IF NOT EXISTS idx_threat_ind_sev ON threat_intel_indicators(severity);",
    "CREATE INDEX IF NOT EXISTS idx_threat_ind_ack ON threat_intel_indicators(is_acknowledged);",
    "CREATE INDEX IF NOT EXISTS idx_threat_ind_gid ON threat_intel_indicators(group_id);",
    """
    CREATE TABLE IF NOT EXISTS surveillance_sync_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        status TEXT DEFAULT 'IDLE',
        last_sync_time TIMESTAMP,
        rules_checked INTEGER DEFAULT 0,
        messages_scanned INTEGER DEFAULT 0,
        alerts_generated INTEGER DEFAULT 0,
        target_scope TEXT DEFAULT 'ALL_AUTHORIZED',
        error_detail TEXT DEFAULT '',
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """,
    """
    INSERT INTO surveillance_sync_state (id, status, rules_checked, messages_scanned, alerts_generated)
    VALUES (1, 'IDLE', 0, 0, 0)
    ON CONFLICT (id) DO NOTHING;
    """,
    """
    CREATE TABLE IF NOT EXISTS hybrid_workers (
        worker_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        role TEXT DEFAULT 'mac_mini',
        status TEXT DEFAULT 'OFFLINE',
        version TEXT DEFAULT '1.0.0',
        platform TEXT DEFAULT 'darwin',
        cpu_cores INTEGER DEFAULT 0,
        cpu_percent DOUBLE PRECISION DEFAULT 0.0,
        total_ram_mb DOUBLE PRECISION DEFAULT 0.0,
        avail_ram_mb DOUBLE PRECISION DEFAULT 0.0,
        current_workload TEXT DEFAULT '',
        capabilities_json TEXT DEFAULT '{}',
        token_hash TEXT NOT NULL,
        token_prefix TEXT DEFAULT '',
        revoked INTEGER DEFAULT 0,
        last_heartbeat_at DOUBLE PRECISION DEFAULT 0.0,
        lease_expires_at DOUBLE PRECISION DEFAULT 0.0,
        registered_at DOUBLE PRECISION DEFAULT 0.0,
        updated_at DOUBLE PRECISION DEFAULT 0.0
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS hybrid_jobs (
        job_id TEXT PRIMARY KEY,
        job_type TEXT NOT NULL,
        execution_mode TEXT DEFAULT 'AUTO',
        target_role TEXT DEFAULT 'mac_mini',
        assigned_worker_id TEXT,
        fencing_token INTEGER DEFAULT 0,
        status TEXT DEFAULT 'QUEUED',
        priority INTEGER DEFAULT 100,
        params_json TEXT DEFAULT '{}',
        progress_json TEXT DEFAULT '{}',
        checkpoint_json TEXT DEFAULT '{}',
        result_json TEXT DEFAULT '{}',
        retrieved_count INTEGER DEFAULT 0,
        persisted_count INTEGER DEFAULT 0,
        analysed_count INTEGER DEFAULT 0,
        failed_count INTEGER DEFAULT 0,
        retry_count INTEGER DEFAULT 0,
        max_retries INTEGER DEFAULT 5,
        wait_reason TEXT DEFAULT '',
        failure_reason TEXT DEFAULT '',
        created_by TEXT DEFAULT 'owner',
        created_at DOUBLE PRECISION DEFAULT 0.0,
        started_at DOUBLE PRECISION DEFAULT 0.0,
        last_heartbeat_at DOUBLE PRECISION DEFAULT 0.0,
        lease_expires_at DOUBLE PRECISION DEFAULT 0.0,
        completed_at DOUBLE PRECISION DEFAULT 0.0,
        updated_at DOUBLE PRECISION DEFAULT 0.0
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_hybrid_jobs_status_prio ON hybrid_jobs(status, target_role, priority, created_at);",
    "CREATE INDEX IF NOT EXISTS idx_hybrid_jobs_worker ON hybrid_jobs(assigned_worker_id, status);",
    """
    CREATE TABLE IF NOT EXISTS hybrid_worker_logs (
        id BIGSERIAL PRIMARY KEY,
        worker_id TEXT NOT NULL,
        job_id TEXT DEFAULT '',
        level TEXT DEFAULT 'INFO',
        message TEXT NOT NULL,
        created_at DOUBLE PRECISION DEFAULT 0.0
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_hybrid_worker_logs_wid ON hybrid_worker_logs(worker_id, id DESC);",
    """
    CREATE TABLE IF NOT EXISTS telegram_session_leases (
        session_key TEXT PRIMARY KEY,
        owner_worker_id TEXT NOT NULL,
        owner_role TEXT DEFAULT 'render',
        fencing_token INTEGER DEFAULT 1,
        lease_expires_at DOUBLE PRECISION DEFAULT 0.0,
        updated_at DOUBLE PRECISION DEFAULT 0.0
    );
    """,
]


_RE_STRFTIME_EPOCH = re.compile(r"CAST\s*\(\s*strftime\s*\(\s*'%s'\s*,\s*([^)]+)\)\s*AS\s+INTEGER\s*\)", re.IGNORECASE)
_RE_STRFTIME_HOUR = re.compile(r"strftime\s*\(\s*'%H'\s*,\s*([^)]+)\)", re.IGNORECASE)
_RE_DATETIME_MINUS = re.compile(r"datetime\s*\(\s*'now'\s*,\s*'-\s*(\d+)\s+(days?|hours?|minutes?)'\s*\)", re.IGNORECASE)
_RE_DATETIME_NOW = re.compile(r"datetime\s*\(\s*'now'\s*\)", re.IGNORECASE)
_RE_INSERT_OR_IGNORE = re.compile(r"\bINSERT\s+OR\s+IGNORE\s+INTO\b", re.IGNORECASE)
_RE_SUBQ_NO_ALIAS = re.compile(r"\bFROM\s*\((.*?)\)\s*(?=(?:WHERE|ORDER|LIMIT|GROUP|HAVING|;|$))", re.IGNORECASE | re.DOTALL)


def translate_sqlite_to_pg(sql: str, return_id: bool = False) -> str:
    """Convert SQLite-compatible parameterized SQL into PostgreSQL ($1, $2, ...) SQL."""
    s = sql.strip()

    # Replace scalar 2-argument MIN/MAX used inside reputation upserts
    s = s.replace("MIN(group_member_reputation.first_seen, excluded.first_seen)", "LEAST(group_member_reputation.first_seen, excluded.first_seen)")
    s = s.replace("MAX(group_member_reputation.last_seen, excluded.last_seen)", "GREATEST(group_member_reputation.last_seen, excluded.last_seen)")

    s = _RE_STRFTIME_EPOCH.sub(r"EXTRACT(EPOCH FROM (\1)::timestamp)::BIGINT", s)
    s = _RE_STRFTIME_HOUR.sub(r"TO_CHAR((\1)::timestamp, 'HH24')", s)
    s = _RE_DATETIME_MINUS.sub(r"(CURRENT_TIMESTAMP - INTERVAL '\1 \2')", s)
    s = _RE_DATETIME_NOW.sub("CURRENT_TIMESTAMP", s)

    append_on_conflict_nothing = False
    if _RE_INSERT_OR_IGNORE.search(s):
        s = _RE_INSERT_OR_IGNORE.sub("INSERT INTO", s)
        append_on_conflict_nothing = True

    # Ensure subqueries inside FROM (...) carry an alias for strict PostgreSQL parser
    if _RE_SUBQ_NO_ALIAS.search(s):
        s = _RE_SUBQ_NO_ALIAS.sub(r"FROM (\1) AS _subq", s)

    # Walk characters outside single-quoted literals to rewrite '?' -> '$1..$N'
    out: List[str] = []
    idx = 1
    in_quote = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "'":
            out.append(ch)
            if in_quote and i + 1 < n and s[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_quote = not in_quote
        elif ch == "?" and not in_quote:
            out.append(f"${idx}")
            idx += 1
        else:
            out.append(ch)
        i += 1
    pg_sql = "".join(out)

    if append_on_conflict_nothing and "ON CONFLICT" not in pg_sql.upper():
        pg_sql = f"{pg_sql.rstrip(';')} ON CONFLICT DO NOTHING"

    if return_id and "RETURNING" not in pg_sql.upper():
        pg_sql = f"{pg_sql.rstrip(';')} RETURNING id"

    return pg_sql


def _parse_iso_to_naive_dt(val: Any) -> Any:
    """Convert ISO timestamp strings or aware datetimes to naive UTC datetime objects for asyncpg."""
    if val is None:
        return None
    if isinstance(val, datetime):
        if val.tzinfo is not None:
            return val.astimezone(timezone.utc).replace(tzinfo=None)
        return val
    if isinstance(val, (int, float)):
        return datetime.fromtimestamp(val, tz=timezone.utc).replace(tzinfo=None)
    if isinstance(val, str):
        raw = val.strip()
        if not raw:
            return None
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if dt.tzinfo is not None:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt
        except Exception:
            for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
                try:
                    return datetime.strptime(raw, fmt)
                except Exception:
                    continue
    return val


def coerce_pg_param_by_type(val: Any, pg_type_name: str) -> Any:
    """Coerce Python value according to PostgreSQL prepared statement parameter type name."""
    t = (pg_type_name or "").lower()
    if val is None:
        return None
    if t in ("timestamp", "timestamptz"):
        return _parse_iso_to_naive_dt(val)
    if t in ("int2", "int4", "int8", "smallint", "integer", "bigint"):
        if isinstance(val, bool):
            return int(val)
        if isinstance(val, str) and val.lstrip("-").isdigit():
            return int(val)
        if isinstance(val, float):
            return int(val)
        return val
    if t in ("float4", "float8", "real", "double precision", "numeric"):
        if isinstance(val, (int, str)) and not isinstance(val, bool):
            try:
                return float(val)
            except Exception:
                return val
        return val
    if t in ("text", "varchar", "bpchar", "name"):
        if isinstance(val, (datetime,)):
            return val.isoformat()
        if not isinstance(val, str):
            return str(val)
    return val


def parse_pg_command_rowcount(status_tag: Any) -> int:
    """Extract affected row count from asyncpg command status string (e.g. 'INSERT 0 42')."""
    if isinstance(status_tag, int):
        return status_tag
    if not isinstance(status_tag, str):
        return 0
    parts = status_tag.strip().split()
    if parts and parts[-1].isdigit():
        return int(parts[-1])
    return 0


_PG_TRANSIENT_MARKERS = (
    "connection was closed",
    "connection does not exist",
    "connection timed out",
    "terminating connection",
    "too many clients",
    "pool is closed",
    "deadlock detected",
    "could not serialize access",
    "connection reset",
    "broken pipe",
    "timeout",
    "cannot acquire",
)


def sanitize_db_error(exc: Exception) -> Tuple[str, Optional[str]]:
    """Return (sanitized_message, sqlstate) without exposing database credentials or blank TimeoutError strings."""
    sqlstate = getattr(exc, "sqlstate", None) or getattr(exc, "pgcode", None)
    sqlstate_str = str(sqlstate) if sqlstate else None
    raw = str(exc or "").strip()
    etype = type(exc).__name__
    if not raw:
        raw = "Database operation timed out" if "timeout" in etype.lower() else etype
    masked = re.sub(r'(postgres(?:ql)?://[^:/@\s]+:)[^@\s]+(@)', r'\1***\2', raw, flags=re.IGNORECASE)
    masked = re.sub(r'(?i)(password\s*=\s*)(\S+)', r'\1***', masked)
    msg = masked if masked.startswith(etype) else f"{etype}: {masked}"
    if sqlstate_str and sqlstate_str not in msg:
        msg = f"{msg} [SQLSTATE {sqlstate_str}]"
    return msg[:320], sqlstate_str


def is_transient_pg_error(exc: Exception) -> bool:
    """Classify retryable PostgreSQL connection/pool/lock/timeout errors vs permanent SQL errors."""
    name = type(exc).__name__.lower()
    if any(k in name for k in (
        "connection", "interface", "timeout", "deadlock", "serialization",
        "toomanyconnections", "cannotconnect", "oserror", "brokenpipe",
    )):
        return True
    msg = str(exc or "").lower()
    return any(m in msg for m in _PG_TRANSIENT_MARKERS)


class _BoundedPoolAcquire:
    """Context manager around asyncpg pool.acquire(timeout=...) compatible with fake test pools."""

    def __init__(self, pool: Any, timeout: float):
        self.pool = pool
        self.timeout = max(0.25, float(timeout or 4.5))
        self._ctx: Any = None

    async def __aenter__(self):
        used_kwarg = False
        try:
            self._ctx = self.pool.acquire(timeout=self.timeout)
            used_kwarg = True
        except TypeError:
            self._ctx = self.pool.acquire()
        wait_budget = self.timeout + 0.35 if used_kwarg else self.timeout
        return await asyncio.wait_for(self._ctx.__aenter__(), timeout=wait_budget)

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self._ctx is not None:
            return await self._ctx.__aexit__(exc_type, exc_val, exc_tb)
        return False


class PostgresPoolWrapper:
    """Async PostgreSQL connection pool manager with bounded retries, pool healing, and schema bootstrapping."""

    def __init__(self, database_url: str, min_size: int = 1, max_size: Optional[int] = None):
        self.raw_url = database_url
        self.dsn, self.ssl_opt = parse_pg_dsn_and_ssl(database_url)
        try:
            env_min = int(os.environ.get("PG_POOL_MIN_SIZE", str(min_size)))
        except Exception:
            env_min = min_size
        self.min_size = max(1, min(env_min, 5))
        constrained = any(os.environ.get(k) for k in ("RENDER", "RENDER_SERVICE_ID", "DOCKER", "DYNO"))
        default_max = "4" if constrained else "8"
        try:
            env_max = int(os.environ.get("PG_POOL_MAX_SIZE", default_max))
        except Exception:
            env_max = int(default_max)
        self.max_size = max_size if max_size is not None else max(self.min_size + 1, min(env_max, 20))
        try:
            self.acquire_timeout = max(1.0, min(float(os.environ.get("PG_ACQUIRE_TIMEOUT", "4.5")), 20.0))
        except Exception:
            self.acquire_timeout = 4.5
        self.pool: Any = None
        self._init_lock = asyncio.Lock()
        self._schema_initialized = False

        # Observable database telemetry & state machine
        self.db_state: str = "DATABASE CONNECTED"
        self.last_successful_query_at: Optional[str] = None
        self.last_failed_query_at: Optional[str] = None
        self.last_error: Optional[str] = None
        self.last_error_code: Optional[str] = None
        self.retry_count: int = 0
        self.consecutive_failures: int = 0
        self.recovery_timestamp: Optional[str] = None
        self._was_unhealthy: bool = False
        self._recovered_until_mono: float = 0.0

    @staticmethod
    def _now_iso() -> str:
        return datetime.now(timezone.utc).replace(tzinfo=None).isoformat()

    def _record_success(self) -> None:
        now_iso = self._now_iso()
        now_m = time.monotonic()
        self.last_successful_query_at = now_iso
        self.consecutive_failures = 0
        if self._was_unhealthy:
            self._was_unhealthy = False
            self.recovery_timestamp = now_iso
            self.db_state = "DATABASE RECOVERED"
            self._recovered_until_mono = now_m + 15.0
            self.last_error = None
            self.last_error_code = None
        elif self.db_state == "DATABASE RECOVERED" and now_m < self._recovered_until_mono:
            pass
        else:
            self.db_state = "DATABASE CONNECTED"
            self.last_error = None
            self.last_error_code = None

    def _record_failure(
        self,
        exc: Exception,
        state: str = "DATABASE UNAVAILABLE",
        increment_retry: bool = False,
    ) -> Tuple[str, Optional[str]]:
        err_msg, sqlstate = sanitize_db_error(exc)
        self.last_failed_query_at = self._now_iso()
        self.last_error = err_msg
        self.last_error_code = sqlstate
        self.consecutive_failures += 1
        if increment_retry:
            self.retry_count += 1
        self._was_unhealthy = True
        self._recovered_until_mono = 0.0
        self.db_state = state
        return err_msg, sqlstate

    def get_pool_metrics(self) -> Dict[str, int]:
        p = self.pool
        if p is None:
            return {"size": 0, "idle": 0, "in_use": 0, "max_size": int(self.max_size)}
        try:
            size = int(p.get_size()) if hasattr(p, "get_size") else 0
            idle = int(p.get_idle_size()) if hasattr(p, "get_idle_size") else 0
            max_sz = int(p.get_max_size()) if hasattr(p, "get_max_size") else int(self.max_size)
            return {
                "size": size,
                "idle": idle,
                "in_use": max(0, size - idle),
                "max_size": max_sz,
            }
        except Exception:
            return {"size": 0, "idle": 0, "in_use": 0, "max_size": int(self.max_size)}

    def get_status_snapshot(self) -> Dict[str, Any]:
        return {
            "db_state": self.db_state,
            "last_successful_query_at": self.last_successful_query_at,
            "last_failed_query_at": self.last_failed_query_at,
            "last_error": self.last_error,
            "error_code": self.last_error_code,
            "retry_count": int(self.retry_count),
            "consecutive_failures": int(self.consecutive_failures),
            "recovery_timestamp": self.recovery_timestamp,
            "pool": self.get_pool_metrics(),
        }

    def _acquire(self, pool: Any, timeout: Optional[float] = None) -> _BoundedPoolAcquire:
        return _BoundedPoolAcquire(pool, timeout if timeout is not None else self.acquire_timeout)

    async def _reset_broken_pool(self):
        old_pool = self.pool
        self.pool = None
        if old_pool is not None:
            try:
                await asyncio.wait_for(old_pool.close(), timeout=3.0)
            except Exception:
                pass

    async def _run_with_pg_retry(self, op_name: str, fn):
        """Execute a pooled PostgreSQL operation with bounded exponential backoff & broken-pool recovery."""
        last_err: Optional[Exception] = None
        for attempt in range(4):
            try:
                pool = await self.ensure_pool()
                result = await fn(pool)
                self._record_success()
                return result
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                last_err = exc
                if not is_transient_pg_error(exc) or attempt >= 3:
                    self._record_failure(exc, state="DATABASE UNAVAILABLE", increment_retry=False)
                    raise
                err_msg, _ = self._record_failure(exc, state="DATABASE RECONNECTING", increment_retry=True)
                ename = type(exc).__name__.lower()
                emsg = str(exc or "").lower()
                if any(k in ename or k in emsg for k in ("connection", "interface", "pool is closed", "terminating connection", "cannotconnect", "brokenpipe", "connection reset")):
                    await self._reset_broken_pool()
                delay = min(4.0, 0.25 * (2 ** attempt))
                logger.warning(f"Transient PostgreSQL error during {op_name} (attempt {attempt + 1}/4): {err_msg}; retrying in {delay:.2f}s")
                await asyncio.sleep(delay)
        if last_err:
            raise last_err

    async def ensure_pool(self):
        if self.pool is not None:
            return self.pool
        async with self._init_lock:
            if self.pool is not None:
                return self.pool
            global asyncpg
            if asyncpg is None:
                try:
                    import asyncpg as _asyncpg  # type: ignore
                    asyncpg = _asyncpg
                except ImportError:
                    raise RuntimeError(
                        "DATABASE_URL points to PostgreSQL, but 'asyncpg' is not installed. "
                        "Install asyncpg>=0.29.0 to use PostgreSQL persistence."
                    )
            last_err = None
            for attempt in range(3):
                try:
                    kwargs: Dict[str, Any] = {
                        "dsn": self.dsn,
                        "min_size": self.min_size,
                        "max_size": self.max_size,
                        "timeout": 8.0,
                        "command_timeout": 35.0,
                        "max_queries": 5000,
                        "max_inactive_connection_lifetime": 120.0,
                    }
                    if self.ssl_opt is not None:
                        kwargs["ssl"] = self.ssl_opt
                    self.pool = await asyncpg.create_pool(**kwargs)
                    return self.pool
                except Exception as exc:
                    last_err = exc
                    err_msg, _ = self._record_failure(exc, state="DATABASE RECONNECTING", increment_retry=True)
                    logger.warning(f"PostgreSQL pool connect attempt {attempt + 1}/3 failed: {err_msg}")
                    if attempt < 2:
                        await asyncio.sleep(0.5 * (2 ** attempt))
            err_msg, _ = sanitize_db_error(last_err) if last_err else ("Connection failed", None)
            if last_err:
                self._record_failure(last_err, state="DATABASE UNAVAILABLE", increment_retry=False)
            raise RuntimeError(f"Failed to connect to PostgreSQL: {err_msg}")

    async def init_schema(self):
        if self._schema_initialized:
            return
        pool = await self.ensure_pool()
        async with self._acquire(pool, timeout=max(8.0, self.acquire_timeout)) as conn:
            for stmt in PG_SCHEMA_STATEMENTS:
                await conn.execute(stmt)
            # Ensure idempotent column additions if upgrading an older PG database
            alter_cols = [
                ("scan_jobs", "phase", "TEXT DEFAULT 'IDLE'"),
                ("scan_jobs", "cursor_offset_id", "BIGINT DEFAULT 0"),
                ("scan_jobs", "min_msg_id", "BIGINT DEFAULT 0"),
                ("scan_jobs", "max_msg_id", "BIGINT DEFAULT 0"),
                ("scan_jobs", "last_committed_batch", "BIGINT DEFAULT 0"),
                ("scan_jobs", "retrieved_count", "BIGINT DEFAULT 0"),
                ("scan_jobs", "persisted_count", "BIGINT DEFAULT 0"),
                ("scan_jobs", "analysed_count", "BIGINT DEFAULT 0"),
                ("scan_jobs", "pending_analysis_count", "BIGINT DEFAULT 0"),
                ("scan_jobs", "failed_count", "BIGINT DEFAULT 0"),
                ("scan_jobs", "skipped_count", "BIGINT DEFAULT 0"),
                ("scan_jobs", "retry_count", "INTEGER DEFAULT 0"),
                ("scan_jobs", "last_checkpoint_at", "TIMESTAMP"),
                ("scan_jobs", "analysis_cursor_id", "BIGINT DEFAULT 0"),
                ("scan_jobs", "target_known", "SMALLINT DEFAULT 0"),
                ("scan_jobs", "recovery_info", "TEXT DEFAULT '{}'"),
            ]
            for tbl, col_name, col_type in alter_cols:
                await conn.execute(f"ALTER TABLE {tbl} ADD COLUMN IF NOT EXISTS {col_name} {col_type};")
        self._schema_initialized = True
        self._record_success()

    async def _prepare_and_coerce(self, conn: Any, pg_sql: str, params: Sequence[Any]) -> Tuple[Any, List[Any]]:
        arg_list = list(params or ())
        if not arg_list:
            return None, arg_list
        if hasattr(conn, "prepare"):
            try:
                stmt = await conn.prepare(pg_sql)
                pg_params = stmt.get_parameters()
                if pg_params and len(pg_params) == len(arg_list):
                    coerced = [
                        coerce_pg_param_by_type(val, getattr(pt, "name", ""))
                        for val, pt in zip(arg_list, pg_params)
                    ]
                    return stmt, coerced
                return stmt, arg_list
            except Exception:
                return None, arg_list
        return None, arg_list

    async def execute(self, pg_sql: str, params: Sequence[Any] = ()) -> int:
        async def _op(pool):
            async with self._acquire(pool) as conn:
                stmt, coerced = await self._prepare_and_coerce(conn, pg_sql, params)
                if stmt is not None:
                    await stmt.fetch(*coerced)
                    status = stmt.get_statusmsg() if hasattr(stmt, "get_statusmsg") else ""
                    return parse_pg_command_rowcount(status)
                status = await conn.execute(pg_sql, *coerced)
                return parse_pg_command_rowcount(status)
        return await self._run_with_pg_retry("execute", _op)

    async def executemany(self, pg_sql: str, seq_of_params: List[Tuple[Any, ...]]) -> int:
        if not seq_of_params:
            return 0
        async def _op(pool):
            async with self._acquire(pool) as conn:
                async with conn.transaction():
                    stmt = await conn.prepare(pg_sql) if hasattr(conn, "prepare") else None
                    pg_types = [getattr(pt, "name", "") for pt in (stmt.get_parameters() or [])] if stmt else []
                    if pg_types and len(pg_types) == len(seq_of_params[0]):
                        coerced_rows = [
                            tuple(coerce_pg_param_by_type(v, t) for v, t in zip(row, pg_types))
                            for row in seq_of_params
                        ]
                    else:
                        coerced_rows = list(seq_of_params)
                    await conn.executemany(pg_sql, coerced_rows)
                    return len(coerced_rows)
        return await self._run_with_pg_retry("executemany", _op)

    async def insert_returning_id(self, pg_sql: str, params: Sequence[Any] = ()) -> int:
        async def _op(pool):
            async with self._acquire(pool) as conn:
                stmt, coerced = await self._prepare_and_coerce(conn, pg_sql, params)
                if stmt is not None:
                    val = await stmt.fetchval(*coerced)
                else:
                    val = await conn.fetchval(pg_sql, *coerced)
                return int(val or 0)
        return await self._run_with_pg_retry("insert_returning_id", _op)

    async def fetchone(self, pg_sql: str, params: Sequence[Any] = ()) -> Optional[Tuple[Any, ...]]:
        async def _op(pool):
            async with self._acquire(pool) as conn:
                stmt, coerced = await self._prepare_and_coerce(conn, pg_sql, params)
                if stmt is not None:
                    rec = await stmt.fetchrow(*coerced)
                else:
                    rec = await conn.fetchrow(pg_sql, *coerced)
                return tuple(rec) if rec is not None else None
        return await self._run_with_pg_retry("fetchone", _op)

    async def fetchall(self, pg_sql: str, params: Sequence[Any] = ()) -> List[Tuple[Any, ...]]:
        async def _op(pool):
            async with self._acquire(pool) as conn:
                stmt, coerced = await self._prepare_and_coerce(conn, pg_sql, params)
                if stmt is not None:
                    recs = await stmt.fetch(*coerced)
                else:
                    recs = await conn.fetch(pg_sql, *coerced)
                return [tuple(r) for r in recs]
        return await self._run_with_pg_retry("fetchall", _op)

    async def bulk_insert_intercepted_messages(self, val_tuples: List[Tuple[Any, ...]]) -> int:
        """High-throughput PostgreSQL UNNEST batch insert returning exact newly persisted row count with transient retry."""
        if not val_tuples:
            return 0
        cols = list(zip(*val_tuples))
        sql = """
            WITH inserted AS (
                INSERT INTO intercepted_messages (
                    group_id, group_title, message_id, user_id, full_name, username, text,
                    media_type, media_path, file_name, file_size, file_hash, date_sent,
                    event_type, ingestion_timestamp, processing_status, processing_result,
                    reply_to_msg_id, raw_metadata
                )
                SELECT * FROM UNNEST(
                    $1::bigint[], $2::text[], $3::bigint[], $4::bigint[], $5::text[], $6::text[], $7::text[],
                    $8::text[], $9::text[], $10::text[], $11::bigint[], $12::text[], $13::timestamp[],
                    $14::text[], $15::timestamp[], $16::text[], $17::text[],
                    $18::bigint[], $19::text[]
                )
                ON CONFLICT (group_id, message_id) DO NOTHING
                RETURNING 1
            )
            SELECT COUNT(*) FROM inserted
        """
        async def _op(pool):
            async with self._acquire(pool, timeout=max(6.0, self.acquire_timeout)) as conn:
                async with conn.transaction():
                    cnt = await conn.fetchval(
                        sql,
                        [int(x) for x in cols[0]],
                        [str(x or "") for x in cols[1]],
                        [int(x) for x in cols[2]],
                        [int(x or 0) for x in cols[3]],
                        [str(x or "Anonymous") for x in cols[4]],
                        [str(x or "") for x in cols[5]],
                        [str(x or "") for x in cols[6]],
                        [str(x or "") for x in cols[7]],
                        [str(x or "") for x in cols[8]],
                        [str(x or "") for x in cols[9]],
                        [int(x or 0) for x in cols[10]],
                        [str(x or "") for x in cols[11]],
                        [_parse_iso_to_naive_dt(x) for x in cols[12]],
                        [str(x or "historical") for x in cols[13]],
                        [_parse_iso_to_naive_dt(x) for x in cols[14]],
                        [str(x or "completed") for x in cols[15]],
                        [str(x or "ok") for x in cols[16]],
                        [int(x) if x is not None else None for x in cols[17]],
                        [str(x or "{}") for x in cols[18]],
                    )
                    return int(cnt or 0)
        return await self._run_with_pg_retry("bulk_insert_intercepted_messages", _op)

    async def get_health(self) -> Dict[str, Any]:
        t0 = time.perf_counter()
        last_exc: Optional[Exception] = None
        for probe_attempt in range(2):
            try:
                pool = await self.ensure_pool()
                async with self._acquire(pool, timeout=1.4) as conn:
                    await asyncio.wait_for(conn.fetchval("SELECT 1"), timeout=1.2)
                    db_bytes = 0
                    try:
                        db_bytes = await asyncio.wait_for(
                            conn.fetchval("SELECT pg_database_size(current_database())"),
                            timeout=0.8,
                        )
                    except Exception:
                        db_bytes = 0
                self._record_success()
                snap = self.get_status_snapshot()
                return {
                    "healthy": True,
                    "backend": "postgres",
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "db_size_mb": round(float(db_bytes or 0) / (1024 * 1024), 2),
                    "wal_size_mb": 0.0,
                    **snap,
                }
            except Exception as exc:
                last_exc = exc
                ename = type(exc).__name__.lower()
                emsg = str(exc or "").lower()
                is_conn_err = any(
                    k in ename or k in emsg
                    for k in ("connection", "interface", "pool is closed", "terminating connection", "cannotconnect", "brokenpipe", "connection reset")
                )
                if probe_attempt == 0 and is_conn_err:
                    self._record_failure(exc, state="DATABASE RECONNECTING", increment_retry=True)
                    await self._reset_broken_pool()
                    continue
                break

        assert last_exc is not None
        pool_metrics = self.get_pool_metrics()
        is_pool_busy = (
            isinstance(last_exc, asyncio.TimeoutError)
            and pool_metrics.get("max_size", 0) > 0
            and pool_metrics.get("in_use", 0) >= pool_metrics.get("max_size", 0)
        )
        state = "DATABASE DEGRADED" if is_pool_busy else "DATABASE UNAVAILABLE"
        err_msg, sqlstate = self._record_failure(last_exc, state=state, increment_retry=False)
        if is_pool_busy:
            err_msg = (
                f"PoolTimeoutError: Connection pool saturated "
                f"({pool_metrics['in_use']}/{pool_metrics['max_size']} in use)"
            )
            self.last_error = err_msg
        snap = self.get_status_snapshot()
        return {
            "healthy": False,
            "degraded": is_pool_busy,
            "backend": "postgres",
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "error": err_msg,
            **snap,
        }

    async def close(self):
        if self.pool is not None:
            try:
                await self.pool.close()
            except Exception:
                pass
            self.pool = None
