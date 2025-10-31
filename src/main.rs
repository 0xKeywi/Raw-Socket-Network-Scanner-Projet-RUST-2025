use std::env;
use std::fs::File;
use std::io::Write;
use std::net::Ipv4Addr;

/// Configuration du programme parsee depuis les arguments CLI
#[derive(Debug, Default)]
struct Config {
    src_ip: Option<String>,
    dst_ip: Option<String>,
    dest_port: Option<u16>,
    src_mac: Option<String>,
    dst_mac: Option<String>,
    l4_protocol: Option<String>,
    timeout_ms: Option<u64>,
    debug_file: Option<String>,
    debug_format: Option<String>,
    ip_bitfield: Option<String>,
    dry_run: bool,
}

// Structure pour l'Ethernet header (Layer 2)
#[derive(Debug, Clone)]
struct EthernetHeader {
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    ether_type: u16, // 0x0800 pour IPv4
}

// Structure pour l'IP header (Layer 3)
#[derive(Debug, Clone)]
struct IpHeader {
    version_ihl: u8,      // version (4 bits) + IHL (4 bits)
    tos: u8,              // Type of service
    total_length: u16,    // longueur totale du paquet IP
    identification: u16,
    flags_fragment: u16,  // flags + fragment offset
    ttl: u8,
    protocol: u8,         // 6=TCP, 17=UDP
    checksum: u16,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
}

// Structure pour TCP header (Layer 4)
#[derive(Debug, Clone)]
struct TcpHeader {
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    data_offset_flags: u16, // data offset (4 bits) + reserved (3 bits) + flags (9 bits)
    window_size: u16,
    checksum: u16,
    urgent_pointer: u16,
}

// Structure pour UDP header (Layer 4)
#[derive(Debug, Clone)]
struct UdpHeader {
    src_port: u16,
    dst_port: u16,
    length: u16,
    checksum: u16,
}

// Structure pour representer un paquet complet
#[derive(Debug, Clone)]
struct Packet {
    ethernet: EthernetHeader,
    ip: IpHeader,
    l4: Layer4,
}

#[derive(Debug, Clone)]
enum Layer4 {
    Tcp(TcpHeader),
    Udp(UdpHeader),
}

impl EthernetHeader {
    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.dst_mac);
        bytes.extend_from_slice(&self.src_mac);
        bytes.extend_from_slice(&self.ether_type.to_be_bytes());
        bytes
    }
}

impl IpHeader {
    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.push(self.version_ihl);
        bytes.push(self.tos);
        bytes.extend_from_slice(&self.total_length.to_be_bytes());
        bytes.extend_from_slice(&self.identification.to_be_bytes());
        bytes.extend_from_slice(&self.flags_fragment.to_be_bytes());
        bytes.push(self.ttl);
        bytes.push(self.protocol);
        bytes.extend_from_slice(&self.checksum.to_be_bytes());
        bytes.extend_from_slice(&self.src_ip);
        bytes.extend_from_slice(&self.dst_ip);
        bytes
    }

    // Calcul du checksum IP (RFC 791)
    fn calculate_checksum(&mut self) {
        self.checksum = 0;
        let bytes = self.to_bytes();
        let sum = compute_checksum(&bytes);
        self.checksum = sum;
    }
}

impl TcpHeader {
    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.src_port.to_be_bytes());
        bytes.extend_from_slice(&self.dst_port.to_be_bytes());
        bytes.extend_from_slice(&self.seq_num.to_be_bytes());
        bytes.extend_from_slice(&self.ack_num.to_be_bytes());
        bytes.extend_from_slice(&self.data_offset_flags.to_be_bytes());
        bytes.extend_from_slice(&self.window_size.to_be_bytes());
        bytes.extend_from_slice(&self.checksum.to_be_bytes());
        bytes.extend_from_slice(&self.urgent_pointer.to_be_bytes());
        bytes
    }

    // Calcul du checksum TCP avec pseudo-header (RFC 793)
    fn calculate_checksum(&mut self, src_ip: &[u8; 4], dst_ip: &[u8; 4]) {
        self.checksum = 0;

        // Construction du pseudo-header pour TCP
        let mut pseudo_header = Vec::new();
        pseudo_header.extend_from_slice(src_ip);
        pseudo_header.extend_from_slice(dst_ip);
        pseudo_header.push(0); // reserved
        pseudo_header.push(6); // protocol TCP
        let tcp_len = 20u16; // taille du header TCP
        pseudo_header.extend_from_slice(&tcp_len.to_be_bytes());

        // Ajout du TCP header
        pseudo_header.extend_from_slice(&self.to_bytes());

        let sum = compute_checksum(&pseudo_header);
        self.checksum = sum;
    }
}

impl UdpHeader {
    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.src_port.to_be_bytes());
        bytes.extend_from_slice(&self.dst_port.to_be_bytes());
        bytes.extend_from_slice(&self.length.to_be_bytes());
        bytes.extend_from_slice(&self.checksum.to_be_bytes());
        bytes
    }

    // Calcul du checksum UDP avec pseudo-header (RFC 768)
    fn calculate_checksum(&mut self, src_ip: &[u8; 4], dst_ip: &[u8; 4]) {
        self.checksum = 0;

        // Construction du pseudo-header pour UDP
        let mut pseudo_header = Vec::new();
        pseudo_header.extend_from_slice(src_ip);
        pseudo_header.extend_from_slice(dst_ip);
        pseudo_header.push(0); // reserved
        pseudo_header.push(17); // protocol UDP
        pseudo_header.extend_from_slice(&self.length.to_be_bytes());

        // Ajout du UDP header
        pseudo_header.extend_from_slice(&self.to_bytes());

        let sum = compute_checksum(&pseudo_header);
        self.checksum = sum;
    }
}

// Fonction pour calculer le checksum (somme sur 16 bits avec complement a 1)
// Utilisé pour IP, TCP et UDP
fn compute_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;

    // Additionner par mots de 16 bits
    for i in (0..data.len()).step_by(2) {
        let word = if i + 1 < data.len() {
            ((data[i] as u32) << 8) | (data[i + 1] as u32)
        } else {
            (data[i] as u32) << 8
        };
        sum += word;
    }

    // Ajouter les retenues (fold carry)
    while (sum >> 16) > 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    // Complement a 1
    !sum as u16
}

// Parser une adresse MAC depuis le format aa:bb:cc:dd:ee:ff
fn parse_mac(mac_str: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = mac_str.split(':').collect();
    if parts.len() != 6 {
        return Err("Format MAC invalide".to_string());
    }

    let mut mac = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(part, 16)
            .map_err(|_| "Valeur MAC invalide".to_string())?;
    }
    Ok(mac)
}

// Parser une adresse IP
fn parse_ip(ip_str: &str) -> Result<[u8; 4], String> {
    let addr: Ipv4Addr = ip_str.parse()
        .map_err(|_| "Adresse IP invalide".to_string())?;
    Ok(addr.octets())
}

// Parser le bitfield IP (format 0x04)
fn parse_ip_bitfield(bitfield_str: &str) -> Result<u16, String> {
    let hex_str = bitfield_str.trim_start_matches("0x");
    let value = u8::from_str_radix(hex_str, 16)
        .map_err(|_| "Format bitfield invalide".to_string())?;
    // Le bitfield est sur les 8 bits de poids fort du champ flags_fragment
    Ok((value as u16) << 8)
}

// Convertir MAC en string pour le JSON
fn mac_to_string(mac: &[u8; 6]) -> String {
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
}

// Convertir IP en string pour le JSON
fn ip_to_string(ip: &[u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

// Parser les arguments en ligne de commande
fn parse_args() -> Result<Config, String> {
    let args: Vec<String> = env::args().collect();
    let mut config = Config::default();

    for arg in args.iter().skip(1) {
        if arg.starts_with("--") {
            let parts: Vec<&str> = arg[2..].splitn(2, '=').collect();

            match parts[0] {
                "src_ip" => {
                    if parts.len() == 2 {
                        config.src_ip = Some(parts[1].to_string());
                    }
                }
                "dst_ip" => {
                    if parts.len() == 2 {
                        config.dst_ip = Some(parts[1].to_string());
                    }
                }
                "dest_port" => {
                    if parts.len() == 2 {
                        config.dest_port = Some(parts[1].parse()
                            .map_err(|_| "Port invalide".to_string())?);
                    }
                }
                "src_mac" => {
                    if parts.len() == 2 {
                        config.src_mac = Some(parts[1].to_string());
                    }
                }
                "dst_mac" => {
                    if parts.len() == 2 {
                        config.dst_mac = Some(parts[1].to_string());
                    }
                }
                "l4_protocol" => {
                    if parts.len() == 2 {
                        config.l4_protocol = Some(parts[1].to_string());
                    }
                }
                "timeout_ms" => {
                    if parts.len() == 2 {
                        config.timeout_ms = Some(parts[1].parse()
                            .map_err(|_| "Timeout invalide".to_string())?);
                    }
                }
                "debug_file" => {
                    if parts.len() == 2 {
                        config.debug_file = Some(parts[1].to_string());
                    }
                }
                "debug_format" => {
                    if parts.len() == 2 {
                        config.debug_format = Some(parts[1].to_string());
                    }
                }
                "ip_bitfield" => {
                    if parts.len() == 2 {
                        config.ip_bitfield = Some(parts[1].to_string());
                    }
                }
                "dry_run" => {
                    config.dry_run = true;
                }
                _ => {
                    return Err(format!("Option inconnue: {}", parts[0]));
                }
            }
        }
    }

    Ok(config)
}

// Construire le paquet selon la config
fn build_packet(config: &Config) -> Result<Packet, String> {
    // Valeurs par defaut
    let default_src_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let default_dst_mac = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    let default_src_ip = [192, 168, 1, 100];
    let default_dst_ip = [192, 168, 1, 1];
    let default_port = 80u16;

    // Parser les MACs
    let src_mac = if let Some(ref mac_str) = config.src_mac {
        parse_mac(mac_str)?
    } else {
        default_src_mac
    };

    let dst_mac = if let Some(ref mac_str) = config.dst_mac {
        parse_mac(mac_str)?
    } else {
        default_dst_mac
    };

    // Parser les IPs
    let src_ip = if let Some(ref ip_str) = config.src_ip {
        parse_ip(ip_str)?
    } else {
        default_src_ip
    };

    let dst_ip = if let Some(ref ip_str) = config.dst_ip {
        parse_ip(ip_str)?
    } else {
        default_dst_ip
    };

    let dest_port = config.dest_port.unwrap_or(default_port);
    let src_port = 54321u16; // port source arbitraire

    // Determiner le protocole L4
    let protocol_str = config.l4_protocol.as_deref().unwrap_or("tcp");
    let is_tcp = protocol_str == "tcp";

    // Construire l'Ethernet header
    let ethernet = EthernetHeader {
        dst_mac,
        src_mac,
        ether_type: 0x0800, // IPv4
    };

    // Calculer la taille totale IP
    let ip_header_len = 20;
    let l4_header_len = if is_tcp { 20 } else { 8 };
    let total_length = ip_header_len + l4_header_len;

    // Construire l'IP header
    let mut flags_fragment = 0u16;

    // Appliquer le bitfield si specifie
    if let Some(ref bitfield_str) = config.ip_bitfield {
        flags_fragment = parse_ip_bitfield(bitfield_str)?;
    }

    let mut ip = IpHeader {
        version_ihl: 0x45, // version 4, IHL 5 (20 bytes)
        tos: 0,
        total_length: total_length as u16,
        identification: 0x1234,
        flags_fragment,
        ttl: 64,
        protocol: if is_tcp { 6 } else { 17 },
        checksum: 0,
        src_ip,
        dst_ip,
    };

    // Calculer le checksum IP
    ip.calculate_checksum();

    // Construire le layer 4
    let l4 = if is_tcp {
        let mut tcp = TcpHeader {
            src_port,
            dst_port: dest_port,
            seq_num: 0x12345678,
            ack_num: 0,
            data_offset_flags: 0x5002, // data offset=5 (20 bytes), flags=SYN
            window_size: 8192,
            checksum: 0,
            urgent_pointer: 0,
        };
        tcp.calculate_checksum(&src_ip, &dst_ip);
        Layer4::Tcp(tcp)
    } else {
        let mut udp = UdpHeader {
            src_port,
            dst_port: dest_port,
            length: 8, // header UDP seulement
            checksum: 0,
        };
        udp.calculate_checksum(&src_ip, &dst_ip);
        Layer4::Udp(udp)
    };

    Ok(Packet { ethernet, ip, l4 })
}

// Ecrire le paquet en format pcap (implementation manuelle du format)
fn write_pcap(packet: &Packet, filename: &str) -> Result<(), String> {
    let mut file = File::create(filename)
        .map_err(|e| format!("Erreur creation fichier pcap: {}", e))?;

    // Ecrire le global header du pcap
    // Format: magic_number(4) + version_major(2) + version_minor(2) + thiszone(4) + sigfigs(4) + snaplen(4) + network(4)
    let magic_number: u32 = 0xa1b2c3d4; // little endian
    let version_major: u16 = 2;
    let version_minor: u16 = 4;
    let thiszone: i32 = 0;
    let sigfigs: u32 = 0;
    let snaplen: u32 = 65535;
    let network: u32 = 1; // Ethernet

    file.write_all(&magic_number.to_le_bytes())
        .map_err(|e| format!("Erreur ecriture pcap: {}", e))?;
    file.write_all(&version_major.to_le_bytes())
        .map_err(|e| format!("Erreur ecriture pcap: {}", e))?;
    file.write_all(&version_minor.to_le_bytes())
        .map_err(|e| format!("Erreur ecriture pcap: {}", e))?;
    file.write_all(&thiszone.to_le_bytes())
        .map_err(|e| format!("Erreur ecriture pcap: {}", e))?;
    file.write_all(&sigfigs.to_le_bytes())
        .map_err(|e| format!("Erreur ecriture pcap: {}", e))?;
    file.write_all(&snaplen.to_le_bytes())
        .map_err(|e| format!("Erreur ecriture pcap: {}", e))?;
    file.write_all(&network.to_le_bytes())
        .map_err(|e| format!("Erreur ecriture pcap: {}", e))?;

    // Construire le paquet complet
    let mut packet_data = Vec::new();
    packet_data.extend_from_slice(&packet.ethernet.to_bytes());
    packet_data.extend_from_slice(&packet.ip.to_bytes());

    match &packet.l4 {
        Layer4::Tcp(tcp) => packet_data.extend_from_slice(&tcp.to_bytes()),
        Layer4::Udp(udp) => packet_data.extend_from_slice(&udp.to_bytes()),
    }

    // Ecrire le packet header
    // Format: ts_sec(4) + ts_usec(4) + incl_len(4) + orig_len(4)
    let ts_sec: u32 = 0; // timestamp simplifié
    let ts_usec: u32 = 0;
    let incl_len: u32 = packet_data.len() as u32;
    let orig_len: u32 = packet_data.len() as u32;

    file.write_all(&ts_sec.to_le_bytes())
        .map_err(|e| format!("Erreur ecriture pcap: {}", e))?;
    file.write_all(&ts_usec.to_le_bytes())
        .map_err(|e| format!("Erreur ecriture pcap: {}", e))?;
    file.write_all(&incl_len.to_le_bytes())
        .map_err(|e| format!("Erreur ecriture pcap: {}", e))?;
    file.write_all(&orig_len.to_le_bytes())
        .map_err(|e| format!("Erreur ecriture pcap: {}", e))?;

    // Ecrire les donnees du paquet
    file.write_all(&packet_data)
        .map_err(|e| format!("Erreur ecriture pcap: {}", e))?;

    Ok(())
}

// Ecrire le paquet en format JSON (implementation manuelle)
fn write_json(packet: &Packet, filename: &str) -> Result<(), String> {
    let mut json = String::new();

    json.push_str("{\n");

    // Ethernet header
    json.push_str("  \"ethernet\": {\n");
    json.push_str(&format!("    \"src_mac\": \"{}\",\n", mac_to_string(&packet.ethernet.src_mac)));
    json.push_str(&format!("    \"dst_mac\": \"{}\",\n", mac_to_string(&packet.ethernet.dst_mac)));
    json.push_str(&format!("    \"ether_type\": \"0x{:04x}\"\n", packet.ethernet.ether_type));
    json.push_str("  },\n");

    // IP header
    json.push_str("  \"ipv4\": {\n");
    json.push_str(&format!("    \"version\": {},\n", (packet.ip.version_ihl >> 4) & 0x0F));
    json.push_str(&format!("    \"ihl\": {},\n", packet.ip.version_ihl & 0x0F));
    json.push_str(&format!("    \"tos\": {},\n", packet.ip.tos));
    json.push_str(&format!("    \"total_length\": {},\n", packet.ip.total_length));
    json.push_str(&format!("    \"identification\": {},\n", packet.ip.identification));
    json.push_str(&format!("    \"flags\": {},\n", (packet.ip.flags_fragment >> 13) & 0x07));
    json.push_str(&format!("    \"fragment_offset\": {},\n", packet.ip.flags_fragment & 0x1FFF));
    json.push_str(&format!("    \"ttl\": {},\n", packet.ip.ttl));
    json.push_str(&format!("    \"protocol\": \"{}\",\n",
        if packet.ip.protocol == 6 { "TCP" } else { "UDP" }));
    json.push_str(&format!("    \"checksum\": \"0x{:04x}\",\n", packet.ip.checksum));
    json.push_str(&format!("    \"src_ip\": \"{}\",\n", ip_to_string(&packet.ip.src_ip)));
    json.push_str(&format!("    \"dst_ip\": \"{}\"\n", ip_to_string(&packet.ip.dst_ip)));
    json.push_str("  },\n");

    // Layer 4
    match &packet.l4 {
        Layer4::Tcp(tcp) => {
            json.push_str("  \"layer4\": {\n");
            json.push_str(&format!("    \"src_port\": {},\n", tcp.src_port));
            json.push_str(&format!("    \"dst_port\": {},\n", tcp.dst_port));
            json.push_str(&format!("    \"seq_num\": {},\n", tcp.seq_num));
            json.push_str(&format!("    \"ack_num\": {},\n", tcp.ack_num));
            json.push_str(&format!("    \"data_offset\": {},\n", (tcp.data_offset_flags >> 12) & 0x0F));
            json.push_str(&format!("    \"flags\": \"0x{:03x}\",\n", tcp.data_offset_flags & 0x01FF));
            json.push_str(&format!("    \"window_size\": {},\n", tcp.window_size));
            json.push_str(&format!("    \"checksum\": \"0x{:04x}\",\n", tcp.checksum));
            json.push_str(&format!("    \"urgent_pointer\": {}\n", tcp.urgent_pointer));
            json.push_str("  }\n");
        }
        Layer4::Udp(udp) => {
            json.push_str("  \"layer4\": {\n");
            json.push_str(&format!("    \"src_port\": {},\n", udp.src_port));
            json.push_str(&format!("    \"dst_port\": {},\n", udp.dst_port));
            json.push_str(&format!("    \"length\": {},\n", udp.length));
            json.push_str(&format!("    \"checksum\": \"0x{:04x}\"\n", udp.checksum));
            json.push_str("  }\n");
        }
    }

    json.push_str("}\n");

    let mut file = File::create(filename)
        .map_err(|e| format!("Erreur creation fichier JSON: {}", e))?;

    file.write_all(json.as_bytes())
        .map_err(|e| format!("Erreur ecriture JSON: {}", e))?;

    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Parser les arguments
    let config = parse_args()?;

    // Construire le paquet
    let packet = build_packet(&config)?;

    // Si debug file est specifie, ecrire le output
    if let Some(ref debug_file) = config.debug_file {
        let format = config.debug_format.as_deref().unwrap_or("pcap");

        match format {
            "pcap" => write_pcap(&packet, debug_file)?,
            "json" => write_json(&packet, debug_file)?,
            _ => {
                eprintln!("Format de debug inconnu: {}", format);
                std::process::exit(1);
            }
        }
    }

    // Simuler le timeout si specifie
    if let Some(timeout) = config.timeout_ms {
        std::thread::sleep(std::time::Duration::from_millis(timeout));
    }

    // En mode dry_run, ne pas envoyer le paquet
    // (pour l'instant on n'envoie jamais car ca necessite root)
    if !config.dry_run {
        // TODO: implementer l'envoi reel via raw socket
    }

    Ok(())
}
