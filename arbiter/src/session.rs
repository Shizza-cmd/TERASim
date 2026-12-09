use std::collections::HashSet;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::characters::{name_reply, NameStatus, NewCharacter, Roster};
use crate::crypt::Cipher;
use crate::opcode::Opcodes;
use crate::packets::{
    self, contains_version, frame, game_id, next_frame, parse_create_user, parse_login,
    parse_player_location, parse_select_user, parse_username, s_account_package_list,
    s_action_end, s_action_stage, s_can_create_user, s_check_username, s_check_version,
    s_create_user, s_get_user_list, s_load_client_account_setting, s_load_topo, s_loading_screen,
    s_login, s_login_account_info, s_login_arbiter, s_player_stat_update, s_select_user,
    s_skill_list, s_spawn_me, template_id, ticket_matches, LoginUser, StartSkill,
    Take, UserListEntry,
};
use crate::starter_skills::starter_skills;
use crate::tickets::Tickets;

const KEY_LEN: usize = 128;
const MAX_PACKET: usize = 0xffff;

/// Arcadia. Both enter-world packets must use this point: `S_LOAD_TOPO` places
/// the camera, `S_SPAWN_ME` places the body. The point is a `SER_POS` recall
/// from the 115.02 datacenter, so it sits on the mesh instead of under it.
const START_ZONE: u32 = 7001;
const START_X: f32 = 88029.7109;
const START_Y: f32 = -5677.0063;
const START_Z: f32 = 1072.8384;
/// How long a swing stays on screen before `S_ACTION_END` releases it.
const SWING: Duration = Duration::from_millis(700);

struct Swing {
    until: Instant,
    end: Vec<u8>,
}

/// Server-side body pose. Spawn packets seed it; `C_PLAYER_LOCATION` updates it.
/// Skill action packets keep their own client-reported xyz and must not be
/// rewritten from this pose mid-swing.
struct Body {
    x: f32,
    y: f32,
    z: f32,
    w: i16,
}

impl Body {
    fn at_start() -> Self {
        Self {
            x: START_X,
            y: START_Y,
            z: START_Z,
            w: 0,
        }
    }
}

pub fn handle(
    mut stream: TcpStream,
    opcodes: Opcodes,
    tickets: Arc<Tickets>,
    characters: Arc<Roster>,
) {
    let peer = stream
        .peer_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| "unknown".into());
    println!("connected {peer}");
    if let Err(err) = session(&mut stream, &opcodes, &tickets, &characters) {
        println!("closed {peer}: {err}");
    }
}

fn session(
    stream: &mut TcpStream,
    opcodes: &Opcodes,
    tickets: &Tickets,
    characters: &Roster,
) -> Result<(), String> {
    stream.set_nodelay(true).map_err(|err| err.to_string())?;
    stream
        .write_all(&[1, 0, 0, 0])
        .map_err(|err| err.to_string())?;
    println!("sent init 1,0,0,0");

    let client1 = read_key(stream, "client key 1")?;
    let server1 = random_key();
    stream.write_all(&server1).map_err(|err| err.to_string())?;

    let client2 = read_key(stream, "client key 2")?;
    let server2 = random_key();
    stream.write_all(&server2).map_err(|err| err.to_string())?;

    let client1_key: [u8; 128] = client1.as_slice().try_into().unwrap();
    let client2_key: [u8; 128] = client2.as_slice().try_into().unwrap();

    let mut cipher = Cipher::new(&client1_key, &client2_key, &server1, &server2);
    let mut plain = Vec::new();
    let mut raw = [0u8; 4096];
    let mut account: Option<String> = None;
    let mut selected: Option<u32> = None;
    let mut naming = false;
    let mut seen = HashSet::new();
    let mut arm_probe = false;
    let mut hold_list = false;
    let mut swing: Option<Swing> = None;
    let mut body = Body::at_start();

    loop {
        loop {
            match next_frame(&mut plain) {
                Take::NeedMore => break,
                Take::BadLength(len) => {
                    return Err(format!("bad frame length {len}"));
                }
                Take::Frame(packet) => {
                    if packet.len() > MAX_PACKET {
                        return Err("frame exceeds limit".into());
                    }
                    dispatch(
                        stream,
                        &mut cipher,
                        opcodes,
                        tickets,
                        characters,
                        &packet,
                        &mut account,
                        &mut selected,
                        &mut naming,
                        &mut seen,
                        &mut arm_probe,
                        &mut hold_list,
                        &mut swing,
                        &mut body,
                    )?;
                }
            }
        }
        if let Some(pending) = swing.as_ref() {
            if Instant::now() >= pending.until {
                release_swing(stream, &mut cipher, &mut swing)?;
            }
        }
        if arm_probe {
            arm_probe = false;
            let account_name = account.as_deref().unwrap();
            probe_replies(
                stream,
                &mut cipher,
                opcodes,
                characters,
                account_name,
                &mut plain,
                &seen,
            )?;
            stream
                .set_read_timeout(None)
                .map_err(|err| err.to_string())?;
            continue;
        }

        let timeout = swing.as_ref().map(|pending| {
            pending
                .until
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1))
        });
        stream
            .set_read_timeout(timeout)
            .map_err(|err| err.to_string())?;
        let n = match stream.read(&mut raw) {
            Ok(n) => n,
            Err(err)
                if err.kind() == ErrorKind::TimedOut || err.kind() == ErrorKind::WouldBlock =>
            {
                release_swing(stream, &mut cipher, &mut swing)?;
                continue;
            }
            Err(err) => return Err(err.to_string()),
        };
        if n == 0 {
            return Err("client closed the socket".into());
        }
        let mut chunk = raw[..n].to_vec();
        cipher.decrypt(&mut chunk);
        plain.extend_from_slice(&chunk);
    }
}

fn dispatch(
    stream: &mut TcpStream,
    cipher: &mut Cipher,
    opcodes: &Opcodes,
    tickets: &Tickets,
    characters: &Roster,
    packet: &[u8],
    account: &mut Option<String>,
    selected: &mut Option<u32>,
    naming: &mut bool,
    seen: &mut HashSet<u16>,
    arm_probe: &mut bool,
    hold_list: &mut bool,
    swing: &mut Option<Swing>,
    body: &mut Body,
) -> Result<(), String> {
    let opcode = u16::from_le_bytes([packet[2], packet[3]]);
    let name = opcodes.name(opcode);
    seen.insert(opcode);
    println!("frame {name} opcode={opcode} bytes={}", packet.len());

    if name == "C_CHECK_VERSION" {
        if contains_version(packet) {
            println!("protocol {}", packets::PROTOCOL_VERSION);
        } else {
            println!(
                "layout does not contain {}",
                packets::PROTOCOL_VERSION
            );
            println!("payload {}", hex(&packet[4..]));
        }
        send(
            stream,
            cipher,
            &s_check_version(require(opcodes, "S_CHECK_VERSION")?),
        )?;
        return Ok(());
    }

    if name == "C_LOGIN_ARBITER" {
        let parsed = parse_login(packet);
        let language = parsed.as_ref().map(|item| item.language).unwrap_or(6);
        let presented = parsed
            .as_ref()
            .map(|item| item.ticket.as_slice())
            .unwrap_or(b"");
        match tickets.find(|ticket| ticket_matches(presented, ticket)) {
            Some(name) => {
                println!("ticket accepted for {name}");
                *account = Some(name);
                send_login(
                    stream,
                    cipher,
                    opcodes,
                    characters,
                    account.as_deref().unwrap(),
                    language,
                )?;
            }
            None => {
                println!(
                    "ticket rejected bytes={} text={} packet={}",
                    presented.len(),
                    String::from_utf8_lossy(presented),
                    hex(packet)
                );
                send(
                    stream,
                    cipher,
                    &s_login_arbiter(require(opcodes, "S_LOGIN_ARBITER")?, false, language),
                )?;
                return Err("ticket rejected".into());
            }
        }
        return Ok(());
    }

    if account.is_some() && name == "C_GET_USER_LIST" {
        if *hold_list {
            *hold_list = false;
            println!("held character list");
            return Ok(());
        }
        send_characters(
            stream,
            cipher,
            opcodes,
            characters,
            account.as_deref().unwrap(),
        )?;
        return Ok(());
    }

    if account.is_some() && name == "C_CAN_CREATE_USER" {
        let ok = characters.allows(account.as_deref().unwrap());
        if ok && opcodes.code("S_CAN_CREATE_USER").is_none() && probe_enabled() {
            *naming = true;
            *arm_probe = true;
            println!("can create: {ok}, probing replies");
            return Ok(());
        }
        reply_bool(stream, cipher, opcodes, "S_CAN_CREATE_USER", ok)?;
        *naming = true;
        *hold_list = ok;
        println!("can create: {ok}");
        return Ok(());
    }

    if account.is_some() && name == "C_CHECK_USERNAME" {
        let status = match parse_username(packet) {
            Some(checked) => name_reply(characters.check(&checked)),
            None => 0,
        };
        reply_byte(stream, cipher, opcodes, "S_CHECK_USERNAME", status)?;
        println!("check name -> {status}");
        return Ok(());
    }

    if account.is_some() && name == "C_CREATE_USER" {
        create_character(
            stream,
            cipher,
            opcodes,
            characters,
            account.as_deref().unwrap(),
            packet,
        )?;
        return Ok(());
    }

    if account.is_some() && name == "C_SELECT_USER" {
        *selected = select_character(
            stream,
            cipher,
            opcodes,
            characters,
            account.as_deref().unwrap(),
            packet,
        )?;
        return Ok(());
    }

    if account.is_some() && name == "C_LOAD_TOPO_FIN" {
        let id = selected.unwrap_or(1);
        *body = Body::at_start();
        if let Some(opcode) = opcodes.code("S_SPAWN_ME") {
            send(
                stream,
                cipher,
                &s_spawn_me(opcode, game_id(id), body.x, body.y, body.z, body.w),
            )?;
            println!("load topo fin -> S_SPAWN_ME id={id}");
        } else {
            println!("load topo fin (no S_SPAWN_ME opcode)");
        }
        if let Some(opcode) = opcodes.code("S_PLAYER_STAT_UPDATE") {
            send(stream, cipher, &s_player_stat_update(opcode))?;
            println!("load topo fin -> S_PLAYER_STAT_UPDATE");
        }
        if let Some(opcode) = opcodes.code("S_SKILL_LIST") {
            if let Some(name) = account.as_deref() {
                if let Some(character) = characters.get(name, id) {
                    let template =
                        template_id(character.race, character.gender, character.class_id);
                    let skills = starter_skills(template);
                    if !skills.is_empty() {
                        send(stream, cipher, &s_skill_list(opcode, skills))?;
                        println!(
                            "load topo fin -> S_SKILL_LIST template={template} n={}",
                            skills.len()
                        );
                    }
                }
            }
        }
        return Ok(());
    }

    // Both hotbar and aimed-shot starts share one swing path (`start_skill`).
    // Action stage/end keep the skill packet's own xyz — not `body` — so a
    // walk echo cannot yank the character mid-swing.
    if name == "C_START_SKILL" || name == "C_START_INSTANCE_SKILL" {
        let parsed = if name == "C_START_SKILL" {
            packets::parse_start_skill(packet)
        } else {
            packets::parse_instance_skill(packet)
        };
        if let Some(mut skill) = parsed {
            let player_id = selected.unwrap_or(1);
            if let Some(name) = account.as_deref() {
                if let Some(character) = characters.get(name, player_id) {
                    skill.template_id =
                        template_id(character.race, character.gender, character.class_id);
                }
            }
            start_skill(stream, cipher, opcodes, player_id, &skill, swing)?;
        }
        return Ok(());
    }

    // Walk / jump report. Always keep `body`. Do not echo `S_USER_LOCATION`
    // for the local player: ground kinds (0 / 7) are client-predicted (echo
    // cancels WASD), and kind 5 arrives already mid-air — echoing it restarts
    // the jump apply at `0xe78de0` and bucks the camera on landing. Peers will
    // need a separate broadcast path later. Still hold updates during a swing
    // only for logging clarity; pose always refreshes.
    if name == "C_PLAYER_LOCATION" {
        if let Some(loc) = parse_player_location(packet) {
            body.x = loc.x;
            body.y = loc.y;
            body.z = loc.z;
            body.w = loc.w;
            if swing.is_some() {
                println!(
                    "player loc kind={} (during swing) ({:.1},{:.1},{:.1})",
                    loc.kind, loc.x, loc.y, loc.z
                );
            } else {
                println!(
                    "player loc kind={} speed={} time={} ({:.1},{:.1},{:.1})->({:.1},{:.1},{:.1})",
                    loc.kind,
                    loc.speed,
                    loc.time,
                    loc.x,
                    loc.y,
                    loc.z,
                    loc.dest_x,
                    loc.dest_y,
                    loc.dest_z
                );
            }
        } else {
            println!("player loc (short frame bytes={})", packet.len());
        }
        return Ok(());
    }

    if name.starts_with("UNKNOWN_") && account.is_some() && *naming {
        if let Some(checked) = lone_username(packet) {
            let status = name_reply(characters.check(&checked));
            reply_byte(stream, cipher, opcodes, "S_CHECK_USERNAME", status)?;
            println!("learned C_CHECK_USERNAME {opcode} -> {status}");
            return Ok(());
        }
        if let Some(parsed) = parse_create_user(packet) {
            if characters.check(&parsed.name) != NameStatus::Invalid
                && (parsed.gender == 0 || parsed.gender == 1)
                && (0..=5).contains(&parsed.race)
                && (0..=12).contains(&parsed.class_id)
            {
                println!("learned C_CREATE_USER {opcode}");
                create_character(
                    stream,
                    cipher,
                    opcodes,
                    characters,
                    account.as_deref().unwrap(),
                    packet,
                )?;
                return Ok(());
            }
        }
        let end = packet.len().min(28);
        println!("payload {}", hex(&packet[4..end]));
    }

    Ok(())
}

fn lone_username(packet: &[u8]) -> Option<String> {
    if !(8..=80).contains(&packet.len()) {
        return None;
    }
    let offset = u16::from_le_bytes([packet[4], packet[5]]) as usize;
    let name = parse_username(packet)?;
    let width = name.encode_utf16().count() * 2 + 2;
    if offset.checked_add(width)? != packet.len() {
        return None;
    }
    if name.is_empty() || name.chars().all(|ch| ch.is_alphabetic()) {
        Some(name)
    } else {
        None
    }
}

fn create_character(
    stream: &mut TcpStream,
    cipher: &mut Cipher,
    opcodes: &Opcodes,
    characters: &Roster,
    account: &str,
    packet: &[u8],
) -> Result<(), String> {
    let Some(parsed) = parse_create_user(packet) else {
        reply_bool(stream, cipher, opcodes, "S_CREATE_USER", false)?;
        println!("create user rejected: short packet");
        return Ok(());
    };
    println!(
        "create packet name={} gender={} race={} class={} random={}",
        parsed.name, parsed.gender, parsed.race, parsed.class_id, parsed.random_name
    );
    let draft = NewCharacter {
        name: parsed.name,
        gender: parsed.gender,
        race: parsed.race,
        class_id: parsed.class_id,
        appearance: parsed.appearance,
        second: parsed.second,
        appearance2: parsed.appearance2,
        details: parsed.details,
        shape: parsed.shape,
    };
    match characters.create(account, draft) {
        Ok(character) => {
            println!(
                "created {} id={} race={} class={} gender={}, waiting for list",
                character.name, character.id, character.race, character.class_id, character.gender
            );
            if opcodes.code("S_CREATE_USER").is_some() {
                reply_bool(stream, cipher, opcodes, "S_CREATE_USER", true)?;
            }
        }
        Err(reason) => {
            println!("create user rejected: {reason:?}");
            if opcodes.code("S_CREATE_USER").is_some() {
                reply_bool(stream, cipher, opcodes, "S_CREATE_USER", false)?;
            }
        }
    }
    Ok(())
}

fn select_character(
    stream: &mut TcpStream,
    cipher: &mut Cipher,
    opcodes: &Opcodes,
    characters: &Roster,
    account: &str,
    packet: &[u8],
) -> Result<Option<u32>, String> {
    let Some(parsed) = parse_select_user(packet) else {
        println!("select user rejected: short packet {}", hex(packet));
        if let Some(opcode) = opcodes.code("S_SELECT_USER") {
            send(stream, cipher, &s_select_user(opcode, false))?;
        }
        return Ok(None);
    };
    println!(
        "select user id={} unk={} payload={}",
        parsed.id,
        parsed.unk,
        hex(&packet[4..])
    );
    let Some(character) = characters.get(account, parsed.id) else {
        println!("select user unknown id {}", parsed.id);
        if let Some(opcode) = opcodes.code("S_SELECT_USER") {
            send(stream, cipher, &s_select_user(opcode, false))?;
        }
        return Ok(None);
    };
    if let Some(opcode) = opcodes.code("S_SELECT_USER") {
        send(stream, cipher, &s_select_user(opcode, true))?;
    }
    if let Some(opcode) = opcodes.code("S_LOGIN") {
        let login = LoginUser {
            id: character.id,
            name: character.name.clone(),
            gender: character.gender,
            race: character.race,
            class_id: character.class_id,
            appearance: character.appearance,
            second: character.second,
            appearance2: character.appearance2,
            details: character.details.clone(),
            shape: character.shape.clone(),
        };
        send(stream, cipher, &s_login(opcode, &login))?;
    }
    if let Some(opcode) = opcodes.code("S_LOAD_TOPO") {
        send(
            stream,
            cipher,
            &s_load_topo(opcode, START_ZONE, START_X, START_Y, START_Z, false),
        )?;
        println!(
            "selected {} id={} -> S_SELECT_USER + S_LOGIN + S_LOAD_TOPO",
            character.name, character.id
        );
    } else {
        println!(
            "selected {} id={} -> S_SELECT_USER + S_LOGIN",
            character.name, character.id
        );
    }
    Ok(Some(character.id))
}

fn send_characters(
    stream: &mut TcpStream,
    cipher: &mut Cipher,
    opcodes: &Opcodes,
    characters: &Roster,
    account: &str,
) -> Result<(), String> {
    let list = characters.list(account);
    let entries: Vec<UserListEntry> = list
        .iter()
        .enumerate()
        .map(|(index, character)| character.list_entry(index as i32 + 1))
        .collect();
    send(
        stream,
        cipher,
        &s_get_user_list(require(opcodes, "S_GET_USER_LIST")?, &entries),
    )?;
    println!("sent {} characters", entries.len());
    Ok(())
}

fn reply_bool(
    stream: &mut TcpStream,
    cipher: &mut Cipher,
    opcodes: &Opcodes,
    name: &str,
    value: bool,
) -> Result<(), String> {
    let Some(opcode) = opcodes.code(name) else {
        println!("opcode map has no {name}");
        return Ok(());
    };
    let packet = if name == "S_CREATE_USER" {
        s_create_user(opcode, value)
    } else {
        s_can_create_user(opcode, value)
    };
    send(stream, cipher, &packet)
}

fn reply_byte(
    stream: &mut TcpStream,
    cipher: &mut Cipher,
    opcodes: &Opcodes,
    name: &str,
    value: u8,
) -> Result<(), String> {
    let Some(opcode) = opcodes.code(name) else {
        println!("opcode map has no {name}");
        return Ok(());
    };
    send(stream, cipher, &s_check_username(opcode, value))
}

fn send_login(
    stream: &mut TcpStream,
    cipher: &mut Cipher,
    opcodes: &Opcodes,
    characters: &Roster,
    account: &str,
    language: u32,
) -> Result<(), String> {
    send(
        stream,
        cipher,
        &s_login_arbiter(require(opcodes, "S_LOGIN_ARBITER")?, true, language),
    )?;
    send(
        stream,
        cipher,
        &s_login_account_info(require(opcodes, "S_LOGIN_ACCOUNT_INFO")?),
    )?;
    if let Some(opcode) = opcodes.code("S_LOADING_SCREEN_CONTROL_INFO") {
        send(stream, cipher, &s_loading_screen(opcode))?;
    }
    if let Some(opcode) = opcodes.code("S_ACCOUNT_PACKAGE_LIST") {
        send(stream, cipher, &s_account_package_list(opcode))?;
    }
    if let Some(opcode) = opcodes.code("S_LOAD_CLIENT_ACCOUNT_SETTING") {
        send(stream, cipher, &s_load_client_account_setting(opcode))?;
    }
    send_characters(stream, cipher, opcodes, characters, account)?;
    println!("sent login replies");
    Ok(())
}

fn start_skill(
    stream: &mut TcpStream,
    cipher: &mut Cipher,
    opcodes: &Opcodes,
    player_id: u32,
    skill: &StartSkill,
    swing: &mut Option<Swing>,
) -> Result<(), String> {
    let Some(stage_opcode) = opcodes.code("S_ACTION_STAGE") else {
        println!("start skill (no S_ACTION_STAGE opcode)");
        return Ok(());
    };
    let Some(end_opcode) = opcodes.code("S_ACTION_END") else {
        println!("start skill (no S_ACTION_END opcode)");
        return Ok(());
    };
    release_swing(stream, cipher, swing)?;
    let id = game_id(player_id);
    send(stream, cipher, &s_action_stage(stage_opcode, id, skill))?;
    println!(
        "start skill {} template={} action={} -> S_ACTION_STAGE",
        skill.skill, skill.template_id, skill.id
    );
    *swing = Some(Swing {
        until: Instant::now() + SWING,
        end: s_action_end(end_opcode, id, skill),
    });
    Ok(())
}

fn release_swing(
    stream: &mut TcpStream,
    cipher: &mut Cipher,
    swing: &mut Option<Swing>,
) -> Result<(), String> {
    if let Some(pending) = swing.take() {
        send(stream, cipher, &pending.end)?;
        println!("skill -> S_ACTION_END");
    }
    Ok(())
}

fn send(stream: &mut TcpStream, cipher: &mut Cipher, packet: &[u8]) -> Result<(), String> {
    let mut owned = packet.to_vec();
    cipher.encrypt(&mut owned);
    stream.write_all(&owned).map_err(|err| err.to_string())
}

fn require(opcodes: &Opcodes, name: &str) -> Result<u16, String> {
    opcodes
        .code(name)
        .ok_or_else(|| format!("opcode map has no {name}"))
}

fn read_key(stream: &mut TcpStream, label: &str) -> Result<Vec<u8>, String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|err| err.to_string())?;
    let mut buf = vec![0u8; KEY_LEN];
    let mut got = 0;
    while got < KEY_LEN {
        match stream.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(err)
                if err.kind() == ErrorKind::TimedOut || err.kind() == ErrorKind::WouldBlock =>
            {
                break;
            }
            Err(err) => return Err(err.to_string()),
        }
    }
    stream
        .set_read_timeout(None)
        .map_err(|err| err.to_string())?;
    if got != KEY_LEN {
        return Err(format!("{label} was {got} bytes: {}", hex(&buf[..got])));
    }
    println!("{label}: {got}");
    Ok(buf)
}

fn random_key() -> [u8; 128] {
    let mut key = [0u8; 128];
    getrandom::getrandom(&mut key).expect("random key");
    key
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

const PROBE_CMD: &str = "target/probe-cmd.txt";
const PROBE_STATE: &str = "target/probe-state.txt";

fn probe_enabled() -> bool {
    std::env::var("TERA_PROBE").ok().as_deref() == Some("1")
}

fn probe_replies(
    stream: &mut TcpStream,
    cipher: &mut Cipher,
    opcodes: &Opcodes,
    characters: &Roster,
    account: &str,
    plain: &mut Vec<u8>,
    seen: &HashSet<u16>,
) -> Result<(), String> {
    let _ = std::fs::write(PROBE_CMD, "");
    note("PROBE ready");
    let mut baseline = seen.clone();
    for packet in wait_frames(stream, cipher, plain, Duration::from_millis(100))? {
        note_packet(opcodes, &packet, &mut baseline);
    }
    loop {
        let command = match std::fs::read_to_string(PROBE_CMD) {
            Ok(text) => text.trim().to_string(),
            Err(_) => String::new(),
        };
        if command.is_empty() {
            for packet in wait_frames(stream, cipher, plain, Duration::from_millis(40))? {
                handle_probe_packet(
                    stream,
                    cipher,
                    opcodes,
                    characters,
                    account,
                    &packet,
                    &mut baseline,
                )?;
            }
            thread::sleep(Duration::from_millis(20));
            continue;
        }
        let _ = std::fs::write(PROBE_CMD, "");
        if command == "quit" {
            note("PROBE quit");
            return Ok(());
        }
        let Some(rest) = command.strip_prefix("send ") else {
            note(&format!("PROBE bad command {command}"));
            continue;
        };
        let mut parts = rest.split_whitespace();
        let (Some(start), Some(end)) = (parts.next(), parts.next()) else {
            note(&format!("PROBE bad range {rest}"));
            continue;
        };
        let (Ok(start), Ok(end)) = (start.parse::<u16>(), end.parse::<u16>()) else {
            note(&format!("PROBE bad range {rest}"));
            continue;
        };
        if start > end {
            note(&format!("PROBE bad range {start} {end}"));
            continue;
        }
        let mut packed = Vec::new();
        let mut sent = 0u32;
        let mut op = start as u32;
        let last = end as u32;
        while op <= last {
            let code = op as u16;
            if !opcodes.has(code) {
                let packet = frame(code, &[1]);
                let mut owned = packet;
                cipher.encrypt(&mut owned);
                packed.extend_from_slice(&owned);
                sent += 1;
            }
            op += 1;
        }
        stream.write_all(&packed).map_err(|err| err.to_string())?;
        let frames = wait_frames(stream, cipher, plain, Duration::from_millis(200))?;
        for packet in frames {
            handle_probe_packet(
                stream,
                cipher,
                opcodes,
                characters,
                account,
                &packet,
                &mut baseline,
            )?;
        }
        note(&format!("PROBE sent {start} {end} count {sent}"));
    }
}

fn handle_probe_packet(
    stream: &mut TcpStream,
    cipher: &mut Cipher,
    opcodes: &Opcodes,
    characters: &Roster,
    account: &str,
    packet: &[u8],
    baseline: &mut HashSet<u16>,
) -> Result<(), String> {
    let opcode = u16::from_le_bytes([packet[2], packet[3]]);
    let name = opcodes.name(opcode);
    let fresh = baseline.insert(opcode);
    if name == "C_GET_USER_LIST" {
        send_characters(stream, cipher, opcodes, characters, account)?;
        return Ok(());
    }
    if name == "C_CAN_CREATE_USER" {
        note("PROBE click");
        return Ok(());
    }
    if fresh && opcode != 43849 && opcode != 48668 {
        let end = packet.len().min(28);
        note(&format!(
            "PROBE rx {name} opcode={opcode} bytes={} {}",
            packet.len(),
            hex(&packet[4..end])
        ));
    }
    Ok(())
}

fn note_packet(opcodes: &Opcodes, packet: &[u8], baseline: &mut HashSet<u16>) {
    let opcode = u16::from_le_bytes([packet[2], packet[3]]);
    baseline.insert(opcode);
    note(&format!(
        "PROBE baseline {} opcode={opcode}",
        opcodes.name(opcode)
    ));
}

fn note(line: &str) {
    println!("{line}");
    let _ = std::io::stdout().flush();
    let _ = std::fs::write(PROBE_STATE, line);
}

fn wait_frames(
    stream: &mut TcpStream,
    cipher: &mut Cipher,
    plain: &mut Vec<u8>,
    timeout: Duration,
) -> Result<Vec<Vec<u8>>, String> {
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| err.to_string())?;
    let mut raw = [0u8; 8192];
    let mut frames = Vec::new();
    loop {
        match stream.read(&mut raw) {
            Ok(0) => return Err("client closed the socket".into()),
            Ok(n) => {
                let mut chunk = raw[..n].to_vec();
                cipher.decrypt(&mut chunk);
                plain.extend_from_slice(&chunk);
                loop {
                    match next_frame(plain) {
                        Take::NeedMore => break,
                        Take::BadLength(len) => {
                            return Err(format!("bad frame length {len}"));
                        }
                        Take::Frame(packet) => {
                            if packet.len() > MAX_PACKET {
                                return Err("frame exceeds limit".into());
                            }
                            frames.push(packet);
                        }
                    }
                }
            }
            Err(err) if is_timeout(&err) => break,
            Err(err) => return Err(err.to_string()),
        }
    }
    Ok(frames)
}

fn is_timeout(err: &std::io::Error) -> bool {
    err.kind() == ErrorKind::TimedOut || err.kind() == ErrorKind::WouldBlock
}
