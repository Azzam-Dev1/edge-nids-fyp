# TLS Analysis for ML-based IDS

module TLSAnalysis;

export {
    # Export variables and types that other scripts can use
    redef enum Log::ID += { TLS_FEATURES };
    
    type TLSFeatures: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        tls_version: string &log &optional;
        cipher_suite: string &log &optional;
        compression_method: string &log &optional;
        server_name: string &log &optional;
        ja3: string &log &optional;
        ja3s: string &log &optional;
        client_extensions: string &log &optional;
        server_extensions: string &log &optional;
        elliptic_curves: string &log &optional;
        ec_point_formats: string &log &optional;
        sig_algs: string &log &optional;
        alpn: string &log &optional;
        session_resumed: bool &log &optional;
        certificate_fingerprints: vector of string &log &optional;
        certificate_count: count &log &optional;
        certificate_validity_days: interval &log &optional;
        key_exchange_group: string &log &optional;
    };
}

# Analyze SSL client hello for detailed TLS features
event ssl_client_hello(c: connection, version: count, possible_ts: time, client_random: string,
                      session_id: string, ciphers: index_vec, comp_methods: index_vec) {
    local features: TLSFeatures;
    features$ts = c$start_time;
    features$uid = c$uid;
    features$id = c$id;
    
    # TLS version
    features$tls_version = fmt("%d", version);
    
    # Cipher suites
    if ( |ciphers| > 0 ) {
        local cipher_str = "";
        for ( i in ciphers ) {
            cipher_str = fmt("%s%s%04x", cipher_str, (i > 0 ? "-" : ""), ciphers[i]);
        }
        features$cipher_suite = cipher_str;
    }
    
    # Compression methods
    if ( |comp_methods| > 0 ) {
        local comp_str = "";
        for ( i in comp_methods ) {
            comp_str = fmt("%s%s%02x", comp_str, (i > 0 ? "-" : ""), comp_methods[i]);
        }
        features$compression_method = comp_str;
    }
    
    # Extensions analysis
    if ( c$ssl?$client_extensions ) {
        local ext_vec: vector of string = vector();
        for ( ext in c$ssl$client_extensions ) {
            ext_vec += fmt("%04x", ext);
        }
        features$client_extensions = join_string_vec(ext_vec, "-");
        
        # Analyze specific extensions
        if ( c$ssl?$client_ext_server_name ) {
            features$server_name = c$ssl$client_ext_server_name;
        }
        
        if ( c$ssl?$client_ext_elliptic_curves ) {
            local curves_vec: vector of string = vector();
            for ( curve in c$ssl$client_ext_elliptic_curves ) {
                curves_vec += fmt("%04x", curve);
            }
            features$elliptic_curves = join_string_vec(curves_vec, "-");
        }
        
        if ( c$ssl?$client_ext_ec_point_formats ) {
            local points_vec: vector of string = vector();
            for ( point in c$ssl$client_ext_ec_point_formats ) {
                points_vec += fmt("%02x", point);
            }
            features$ec_point_formats = join_string_vec(points_vec, "-");
        }
        
        if ( c$ssl?$client_ext_signature_algorithms ) {
            local sig_vec: vector of string = vector();
            for ( sig in c$ssl$client_ext_signature_algorithms ) {
                sig_vec += fmt("%04x", sig);
            }
            features$sig_algs = join_string_vec(sig_vec, "-");
        }
        
        if ( c$ssl?$client_ext_alpn ) {
            local alpn_vec: vector of string = vector();
            for ( proto in c$ssl$client_ext_alpn ) {
                alpn_vec += proto;
            }
            features$alpn = join_string_vec(alpn_vec, ",");
        }
    }
    
    # JA3 fingerprint (if available from package)
    if ( c$ssl?$ja3 ) {
        features$ja3 = c$ssl$ja3;
    }
    
    Log::write(TLSAnalysis::TLS_FEATURES, features);
}

# Analyze SSL server hello for detailed TLS features
event ssl_server_hello(c: connection, version: count, server_random: string, session_id: string,
                      cipher: count, comp_method: count) {
    # This event complements the client hello analysis
    # Server-specific features would be added here
}

# Analyze SSL established for additional features
event ssl_established(c: connection, version: string, cipher: string) {
    # This event provides additional context after handshake completion
}

# Analyze X.509 certificates for certificate-based features
event x509_certificate(c: connection, is_orig: bool, cert: X509::Certificate, chain_idx: count) {
    # Certificate analysis would be implemented here
    # This could include fingerprint analysis, validity period calculation, etc.
}

# Utility function to join vector of strings
function join_string_vec(vec: vector of string, separator: string): string {
    local result = "";
    for ( i in vec ) {
        if ( i == 0 )
            result = vec[i];
        else
            result = fmt("%s%s%s", result, separator, vec[i]);
    }
    return result;
}

# Initialize the logging stream
event zeek_init() {
    Log::create_stream(TLSAnalysis::TLS_FEATURES, [$columns=TLSFeatures, $path="tls_features"]);
}