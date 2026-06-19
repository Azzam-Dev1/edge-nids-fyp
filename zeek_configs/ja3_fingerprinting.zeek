# JA3 Fingerprinting for ML-based IDS
# Based on Salesforce JA3 implementation

module JA3;

export {
    redef enum Log::ID += { LOG };

    type Info: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        ja3: string &log &optional;
        ja3s: string &log &optional;
        version: string &log &optional;
        cipher: string &log &optional;
        extensions: string &log &optional;
        curves: string &log &optional;
        points: string &log &optional;
        server_name: string &log &optional;
    };
}

# Event handler for JA3 client fingerprinting
event ssl_client_hello(c: connection, version: count, possible_ts: time, client_random: string, 
                      session_id: string, ciphers: index_vec, comp_methods: index_vec) {
    local info: JA3::Info;
    info$ts = c$start_time;
    info$uid = c$uid;
    info$id = c$id;
    
    # Extract JA3 components
    local version_str = fmt("%04x", version);
    local ciphers_str = join_strings_vec(ciphers, "-");
    local extensions_str = "";
    local curves_str = "";
    local points_str = "";
    
    # Extract extensions if available
    if ( c$ssl?$client_extensions ) {
        local ext_vec: vector of string = vector();
        for ( ext in c$ssl$client_extensions ) {
            ext_vec += fmt("%04x", ext);
        }
        extensions_str = join_strings_vec(ext_vec, "-");
        
        # Extract elliptic curves and point formats
        if ( c$ssl?$client_ext_ec_point_formats ) {
            local points_vec: vector of string = vector();
            for ( point in c$ssl$client_ext_ec_point_formats ) {
                points_vec += fmt("%02x", point);
            }
            points_str = join_strings_vec(points_vec, "-");
        }
        
        if ( c$ssl?$client_ext_elliptic_curves ) {
            local curves_vec: vector of string = vector();
            for ( curve in c$ssl$client_ext_elliptic_curves ) {
                curves_vec += fmt("%04x", curve);
            }
            curves_str = join_strings_vec(curves_vec, "-");
        }
    }
    
    # Create JA3 string
    local ja3_str = fmt("%s,%s,%s,%s,%s", version_str, ciphers_str, extensions_str, curves_str, points_str);
    
    # Calculate MD5 hash
    local ja3_hash = md5_hash(ja3_str);
    info$ja3 = ja3_hash;
    
    # Add additional fields
    info$version = version_str;
    info$cipher = ciphers_str;
    info$extensions = extensions_str;
    info$curves = curves_str;
    info$points = points_str;
    
    # Add server name if available
    if ( c$ssl?$server_name ) {
        info$server_name = c$ssl$server_name;
    }
    
    Log::write(JA3::LOG, info);
}

# Event handler for JA3 server fingerprinting
event ssl_server_hello(c: connection, version: count, server_random: string, session_id: string, 
                      cipher: count, comp_method: count) {
    local info: JA3::Info;
    info$ts = c$start_time;
    info$uid = c$uid;
    info$id = c$id;
    
    # Extract JA3S components
    local version_str = fmt("%04x", version);
    local cipher_str = fmt("%04x", cipher);
    local extensions_str = "";
    
    # Extract extensions if available
    if ( c$ssl?$server_extensions ) {
        local ext_vec: vector of string = vector();
        for ( ext in c$ssl$server_extensions ) {
            ext_vec += fmt("%04x", ext);
        }
        extensions_str = join_strings_vec(ext_vec, "-");
    }
    
    # Create JA3S string
    local ja3s_str = fmt("%s,%s,%s", version_str, cipher_str, extensions_str);
    
    # Calculate MD5 hash
    local ja3s_hash = md5_hash(ja3s_str);
    info$ja3s = ja3s_hash;
    
    Log::write(JA3::LOG, info);
}

# Utility function to join vector of counts as hex strings
function join_strings_vec(vec: vector of count, separator: string): string {
    local result = "";
    for ( i in vec ) {
        if ( i == 0 )
            result = fmt("%s%04x", result, vec[i]);
        else
            result = fmt("%s%s%04x", result, separator, vec[i]);
    }
    return result;
}