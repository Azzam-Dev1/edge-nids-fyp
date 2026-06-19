# Custom Feature Extraction for ML-based IDS

module CustomFeatures;

export {
    redef enum Log::ID += { 
        ML_FEATURES,
        BEHAVIORAL_FEATURES,
        TEMPORAL_FEATURES
    };
    
    # Main ML features record
    type MLFeatures: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        # Flow-level features
        flow_duration: interval &log;
        total_packets: count &log;
        packet_rate: double &log;
        avg_packet_size: double &log;
        std_packet_size: double &log;
        total_bytes: count &log;
        bytes_rate: double &log;
        direction_ratio: double &log;
        # TLS-specific features
        tls_version: string &log &optional;
        cipher_suite_count: count &log;
        ja3_hash: string &log &optional;
        certificate_length: count &log;
        certificate_validity_period: interval &log;
        sni_length: count &log;
        # Behavioral features
        connection_burst_count: count &log;
        packet_burst_patterns: string &log &optional;
        byte_distribution: string &log &optional;
        # Temporal features
        flow_start_hour: count &log;
        inter_arrival_time_stats: string &log &optional;
    };
    
    # Behavioral features record
    type BehavioralFeatures: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        connection_frequency: double &log;
        byte_pattern_entropy: double &log;
        protocol_mix: string &log &optional;
        session_duration: interval &log;
        request_response_ratio: double &log;
        error_rate: double &log;
    };
    
    # Temporal features record
    type TemporalFeatures: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        time_since_last_flow: interval &log;
        daily_flow_count: count &log;
        hourly_flow_distribution: string &log &optional;
        weekly_pattern: string &log &optional;
        seasonal_trend: string &log &optional;
    };
}

# Global variables for tracking behavioral patterns
global connection_tracker: table[addr] of vector of time = table();
global flow_counter: table[addr, addr] of count = table();
global last_flow_time: table[addr, addr] of time = table();

# Extract ML features from connection
event connection_state_remove(c: connection) {
    local features: MLFeatures;
    features$ts = c$start_time;
    features$uid = c$uid;
    features$id = c$id;
    
    # Flow-level features
    features$flow_duration = c$duration;
    features$total_packets = c$orig_pkts + c$resp_pkts;
    features$packet_rate = (c$orig_pkts + c$resp_pkts) / (c$duration > 0sec ? c$duration : 1sec);
    
    local total_bytes = c$orig_size + c$resp_size;
    features$total_bytes = total_bytes;
    features$bytes_rate = total_bytes / (c$duration > 0sec ? c$duration : 1sec);
    
    if (c$orig_pkts + c$resp_pkts > 0) {
        features$avg_packet_size = total_bytes / (c$orig_pkts + c$resp_pkts);
    } else {
        features$avg_packet_size = 0.0;
    }
    
    # Simplified standard deviation calculation
    local orig_avg = c$orig_pkts > 0 ? c$orig_size / c$orig_pkts : 0;
    local resp_avg = c$resp_pkts > 0 ? c$resp_size / c$resp_pkts : 0;
    features$std_packet_size = fabs(orig_avg - resp_avg);
    
    features$direction_ratio = c$resp_size > 0 ? c$orig_size / c$resp_size : 0.0;
    
    # TLS-specific features (if available)
    if ( c$proto == "tcp" && (c$id$resp_p == 443/tcp || c$id$resp_p == 443/udp) ) {
        features$cipher_suite_count = 1;  # Simplified
        features$certificate_length = 1;  # Simplified
        features$certificate_validity_period = 365day;  # Simplified
        features$sni_length = 0;  # Would be extracted from SSL logs
    } else {
        features$cipher_suite_count = 0;
        features$certificate_length = 0;
        features$certificate_validity_period = 0sec;
        features$sni_length = 0;
    }
    
    # Temporal features
    features$flow_start_hour = hour_of_day(c$start_time);
    
    # Track connection for behavioral analysis
    track_connection(c);
    
    Log::write(CustomFeatures::ML_FEATURES, features);
}

# Track connections for behavioral analysis
function track_connection(c: connection) {
    local orig_h = c$id$orig_h;
    local resp_h = c$id$resp_h;
    
    # Update connection tracker
    if ( orig_h !in connection_tracker ) {
        connection_tracker[orig_h] = vector();
    }
    connection_tracker[orig_h] += c$start_time;
    
    # Keep only recent connections (last hour)
    local cutoff_time = c$start_time - 1hr;
    local filtered_vec: vector of time = vector();
    for ( t in connection_tracker[orig_h] ) {
        if ( connection_tracker[orig_h][t] >= cutoff_time ) {
            filtered_vec += connection_tracker[orig_h][t];
        }
    }
    connection_tracker[orig_h] = filtered_vec;
    
    # Update flow counter
    local key = [orig_h, resp_h];
    if ( key in flow_counter ) {
        flow_counter[key] = flow_counter[key] + 1;
    } else {
        flow_counter[key] = 1;
    }
    
    # Update last flow time
    last_flow_time[key] = c$start_time;
}

# Extract behavioral features periodically
event behavioral_analysis_timer(t: time) {
    # This would run periodically to analyze behavioral patterns
    # Implementation would analyze connection_tracker and flow_counter
    # to extract behavioral features
    
    # Reschedule timer
    schedule 5min { behavioral_analysis_timer(time) };
}

# Extract temporal features
event temporal_analysis_timer(t: time) {
    # This would run periodically to analyze temporal patterns
    # Implementation would analyze timing patterns and trends
    
    # Reschedule timer
    schedule 1hr { temporal_analysis_timer(time) };
}

# Initialize custom features logging
event zeek_init() {
    Log::create_stream(CustomFeatures::ML_FEATURES, [$columns=MLFeatures, $path="ml_features"]);
    Log::create_stream(CustomFeatures::BEHAVIORAL_FEATURES, [$columns=BehavioralFeatures, $path="behavioral_features"]);
    Log::create_stream(CustomFeatures::TEMPORAL_FEATURES, [$columns=TemporalFeatures, $path="temporal_features"]);
    
    # Schedule periodic analysis
    schedule 5min { behavioral_analysis_timer(time) };
    schedule 1hr { temporal_analysis_timer(time) };
}

# Utility function to calculate hour of day
function hour_of_day(t: time): count {
    local ts = fmt("%.0f", t);  # Convert to timestamp
    local hour = strftime("%H", t);  # Get hour as string
    return to_count(hour, 0);  # Convert to count
}