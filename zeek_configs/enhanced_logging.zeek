# Enhanced Logging for ML-based IDS

module EnhancedLogging;

export {
    redef enum Log::ID += { 
        FLOW_LOG,
        TLS_LOG,
        CERT_LOG,
        ALERT_LOG
    };

    # Flow log record
    type FlowInfo: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        proto: string &log;
        service: string &log &optional;
        duration: interval &log;
        orig_bytes: count &log;
        resp_bytes: count &log;
        orig_pkts: count &log;
        resp_pkts: count &log;
        conn_state: string &log;
        local_orig: bool &log;
        local_resp: bool &log;
        missed_bytes: count &log;
        history: string &log &optional;
        orig_cc: string &log &optional;
        resp_cc: string &log &optional;
        community_id: string &log &optional;
    };

    # TLS log record
    type TLSInfo: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        version: string &log &optional;
        cipher: string &log &optional;
        ja3: string &log &optional;
        ja3s: string &log &optional;
        server_name: string &log &optional;
        validity_period: interval &log &optional;
        cert_chain_length: count &log &optional;
        community_id: string &log &optional;
    };

    # Certificate log record
    type CertInfo: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        cert_hash: string &log;
        subject: string &log;
        issuer: string &log;
        not_valid_before: time &log;
        not_valid_after: time &log;
        key_alg: string &log &optional;
        sig_alg: string &log &optional;
        key_type: string &log &optional;
        key_length: count &log &optional;
    };

    # Alert log record
    type AlertInfo: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        alert_type: string &log;
        confidence: double &log;
        severity: string &log;
        msg: string &log;
        sub_msg: string &log &optional;
        src_addr: addr &log;
        dst_addr: addr &log;
        src_port: port &log;
        dst_port: port &log;
    };
}

# Enhanced connection logging
event connection_state_remove(c: connection) {
    local info: EnhancedLogging::FlowInfo;
    info$ts = c$start_time;
    info$uid = c$uid;
    info$id = c$id;
    info$proto = c$proto;
    info$duration = c$duration;
    info$orig_bytes = c$orig_size;
    info$resp_bytes = c$resp_size;
    info$orig_pkts = c$orig_pkts;
    info$resp_pkts = c$resp_pkts;
    info$conn_state = c$conn_state;
    info$local_orig = c$local_orig;
    info$local_resp = c$local_resp;
    info$missed_bytes = c$missed_bytes;
    
    # Add service if available
    if ( c?$service ) {
        info$service = c$service;
    }
    
    # Add history if available
    if ( c?$history ) {
        info$history = c$history;
    }
    
    # Add country codes if available
    if ( c?$orig_cc ) {
        info$orig_cc = c$orig_cc;
    }
    if ( c?$resp_cc ) {
        info$resp_cc = c$resp_cc;
    }
    
    # Add community ID for flow correlation
    if ( c?$community_id ) {
        info$community_id = c$community_id;
    }
    
    Log::write(EnhancedLogging::FLOW_LOG, info);
}

# Enhanced SSL logging
event ssl_established(c: connection, version: string, cipher: string) {
    local info: EnhancedLogging::TLSInfo;
    info$ts = c$start_time;
    info$uid = c$uid;
    info$id = c$id;
    info$version = version;
    info$cipher = cipher;
    
    # Add JA3 fingerprint if available
    if ( c$ssl?$ja3 ) {
        info$ja3 = c$ssl$ja3;
    }
    
    # Add JA3S fingerprint if available
    if ( c$ssl?$ja3s ) {
        info$ja3s = c$ssl$ja3s;
    }
    
    # Add server name if available
    if ( c$ssl?$server_name ) {
        info$server_name = c$ssl$server_name;
    }
    
    # Add community ID
    if ( c?$community_id ) {
        info$community_id = c$community_id;
    }
    
    Log::write(EnhancedLogging::TLS_LOG, info);
}

# Enhanced X.509 certificate logging
event x509_certificate(c: connection, is_orig: bool, cert: X509::Certificate, chain_idx: count) {
    local info: EnhancedLogging::CertInfo;
    info$ts = c$start_time;
    info$uid = c$uid;
    info$id = c$id;
    info$cert_hash = cert$fingerprint;
    info$subject = cert$subject;
    info$issuer = cert$issuer;
    info$not_valid_before = cert$not_valid_before;
    info$not_valid_after = cert$not_valid_after;
    
    # Add key algorithm information
    if ( cert?$key_alg ) {
        info$key_alg = cert$key_alg;
    }
    
    # Add signature algorithm information
    if ( cert?$sig_alg ) {
        info$sig_alg = cert$sig_alg;
    }
    
    # Add key type and length
    if ( cert?$key_type ) {
        info$key_type = cert$key_type;
    }
    if ( cert?$key_length ) {
        info$key_length = cert$key_length;
    }
    
    Log::write(EnhancedLogging::CERT_LOG, info);
}

# Function to log ML-based alerts
function log_ml_alert(c: connection, alert_type: string, confidence: double, 
                     severity: string, msg: string, sub_msg: string) {
    local info: EnhancedLogging::AlertInfo;
    info$ts = c$start_time;
    info$uid = c$uid;
    info$id = c$id;
    info$alert_type = alert_type;
    info$confidence = confidence;
    info$severity = severity;
    info$msg = msg;
    info$sub_msg = sub_msg;
    info$src_addr = c$id$orig_h;
    info$dst_addr = c$id$resp_h;
    info$src_port = c$id$orig_p;
    info$dst_port = c$id$resp_p;
    
    Log::write(EnhancedLogging::ALERT_LOG, info);
}

# Initialize logging streams
event zeek_init() {
    Log::create_stream(EnhancedLogging::FLOW_LOG, [$columns=FlowInfo, $path="ml_flow"]);
    Log::create_stream(EnhancedLogging::TLS_LOG, [$columns=TLSInfo, $path="ml_tls"]);
    Log::create_stream(EnhancedLogging::CERT_LOG, [$columns=CertInfo, $path="ml_cert"]);
    Log::create_stream(EnhancedLogging::ALERT_LOG, [$columns=AlertInfo, $path="ml_alert"]);
}