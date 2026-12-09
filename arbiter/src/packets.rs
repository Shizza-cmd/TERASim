pub const PROTOCOL_VERSION: i32 = 387463;

pub fn frame(opcode: u16, payload: &[u8]) -> Vec<u8> {
    let len = (4 + payload.len()) as u16;
    let mut out = Vec::with_capacity(len as usize);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&opcode.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn contains_version(packet: &[u8]) -> bool {
    let needle = PROTOCOL_VERSION.to_le_bytes();
    packet.windows(4).any(|window| window == needle)
}

pub fn s_check_version(opcode: u16) -> Vec<u8> {
    frame(opcode, &[1])
}

pub fn s_login_arbiter(opcode: u16, success: bool, language: u32) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(u8::from(success));
    payload.push(0);
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&language.to_le_bytes());
    payload.push(0);
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    frame(opcode, &payload)
}

pub fn s_login_account_info(opcode: u16) -> Vec<u8> {
    let name = utf16_z("Local");
    let empty = utf16_z("");
    let mut payload = vec![0u8; 18];
    payload[6..14].copy_from_slice(&1u64.to_le_bytes());
    let name_at = (4 + payload.len()) as u16;
    let api_at = name_at + name.len() as u16;
    let token_at = api_at + empty.len() as u16;
    payload[0..2].copy_from_slice(&name_at.to_le_bytes());
    payload[2..4].copy_from_slice(&api_at.to_le_bytes());
    payload[4..6].copy_from_slice(&token_at.to_le_bytes());
    payload.extend_from_slice(&name);
    payload.extend_from_slice(&empty);
    payload.extend_from_slice(&empty);
    frame(opcode, &payload)
}

pub fn s_loading_screen(opcode: u16) -> Vec<u8> {
    frame(opcode, &[0])
}

pub fn s_account_package_list(opcode: u16) -> Vec<u8> {
    frame(opcode, &0u32.to_le_bytes())
}

pub fn s_load_client_account_setting(opcode: u16) -> Vec<u8> {
    frame(opcode, &0u32.to_le_bytes())
}

pub struct UserListEntry {
    pub id: u32,
    pub name: String,
    pub lobby_gender: i32,
    pub race: i32,
    pub class_id: i32,
    pub appearance: [u8; 8],
    pub second: bool,
    pub appearance2: u32,
    pub details: Vec<u8>,
    pub shape: Vec<u8>,
    pub position: i32,
}

pub struct CreateUser {
    pub name: String,
    pub gender: i32,
    pub race: i32,
    pub class_id: i32,
    pub appearance: [u8; 8],
    pub second: bool,
    pub appearance2: u32,
    pub random_name: bool,
    pub details: Vec<u8>,
    pub shape: Vec<u8>,
}

pub fn s_can_create_user(opcode: u16, ok: bool) -> Vec<u8> {
    frame(opcode, &[u8::from(ok)])
}

pub fn s_check_username(opcode: u16, result: u8) -> Vec<u8> {
    frame(opcode, &[result])
}

pub fn s_create_user(opcode: u16, success: bool) -> Vec<u8> {
    frame(opcode, &[u8::from(success)])
}

pub fn s_select_user(opcode: u16, ok: bool) -> Vec<u8> {
    frame(opcode, &[u8::from(ok)])
}

/// Minimal `S_LOAD_TOPO` for 115.02: zone + xyz + quick.
pub fn s_load_topo(opcode: u16, zone: u32, x: f32, y: f32, z: f32, quick: bool) -> Vec<u8> {
    let mut payload = Vec::with_capacity(17);
    payload.extend_from_slice(&zone.to_le_bytes());
    payload.extend_from_slice(&x.to_le_bytes());
    payload.extend_from_slice(&y.to_le_bytes());
    payload.extend_from_slice(&z.to_le_bytes());
    payload.push(u8::from(quick));
    frame(opcode, &payload)
}

/// Session entity id shared by `S_LOGIN` and `S_SPAWN_ME`.
pub fn game_id(player_id: u32) -> u64 {
    0x0000_0001_0000_0000 | u64::from(player_id)
}

/// `S_SPAWN_ME` for 115.02. See `protocol/defs/S_SPAWN_ME.1.def`.
pub fn s_spawn_me(opcode: u16, game_id: u64, x: f32, y: f32, z: f32, w: i16) -> Vec<u8> {
    let mut payload = Vec::with_capacity(24);
    payload.extend_from_slice(&game_id.to_le_bytes());
    payload.extend_from_slice(&x.to_le_bytes());
    payload.extend_from_slice(&y.to_le_bytes());
    payload.extend_from_slice(&z.to_le_bytes());
    payload.extend_from_slice(&w.to_le_bytes());
    payload.push(1); // alive
    payload.push(1); // isVisible
    frame(opcode, &payload)
}

/// `S_PLAYER_STAT_UPDATE` for 115.02. Layout matches `S_PLAYER_STAT_UPDATE.17`.
/// HP percent is `hp / maxHp`. The RE bar is `stamina / (staminaMax + staminaBonus)`.
/// A zero max paints NaN and rejects LMB/RMB.
pub fn s_player_stat_update(opcode: u16) -> Vec<u8> {
    let mut payload = vec![0u8; 0x16b];
    write_i64(&mut payload, 0x00, 1000); // hp
    write_i32(&mut payload, 0x08, 1000); // mp
    write_i64(&mut payload, 0x14, 1000); // maxHp
    write_i32(&mut payload, 0x1c, 1000); // maxMp
    write_u16(&mut payload, 0x3c, 100); // attackSpeed
    write_u16(&mut payload, 0x3e, 110); // runSpeed
    write_u16(&mut payload, 0x40, 60); // walkSpeed
    write_u16(&mut payload, 0x100, 1); // level
    payload[0x106] = 1; // alive
    write_i32(&mut payload, 0x10f, 1000); // condition
    write_i32(&mut payload, 0x113, 1000); // conditionMax
    write_i32(&mut payload, 0x117, 1000); // stamina, the RE bar
    write_i32(&mut payload, 0x11b, 1000); // staminaMax
    write_i32(&mut payload, 0x13f, 1); // trueLevel
    frame(opcode, &payload)
}

/// `S_SKILL_LIST` for 115.02. Handler `0xeb81d0` walks the list at packet `+6`.
/// Each element is 13 bytes: own offset, next offset, `uint64` id, `bool` active.
pub fn s_skill_list(opcode: u16, skills: &[u64]) -> Vec<u8> {
    let mut payload = vec![0u8; 4];
    if skills.is_empty() {
        return frame(opcode, &payload);
    }
    let mut starts = Vec::with_capacity(skills.len());
    for id in skills {
        let start = (4 + payload.len()) as u16;
        starts.push(start);
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&id.to_le_bytes());
        payload.push(1);
    }
    for (index, start) in starts.iter().enumerate() {
        let next = starts.get(index + 1).copied().unwrap_or(0);
        let at = (*start as usize) - 4;
        write_u16(&mut payload, at, *start);
        write_u16(&mut payload, at + 2, next);
    }
    write_u16(&mut payload, 0, skills.len() as u16);
    write_u16(&mut payload, 2, starts[0]);
    frame(opcode, &payload)
}

/// Shared swing fields for both `C_START_SKILL` and `C_START_INSTANCE_SKILL`.
/// Session fills `template_id` from the character; neither client packet carries it.
pub struct StartSkill {
    pub id: u32,
    pub template_id: i32,
    pub skill: u64,
    pub w: i16,
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub dest_x: f32,
    pub dest_y: f32,
    pub dest_z: f32,
    pub moving: bool,
    pub target: u64,
}

/// `C_START_SKILL` as the 115.02 client writes it. 58 bytes: action id,
/// checksum, skill key, facing, two positions, three flags, target, trailing flag.
pub fn parse_start_skill(packet: &[u8]) -> Option<StartSkill> {
    if packet.len() < 0x3a {
        return None;
    }
    Some(StartSkill {
        id: u32::from_le_bytes(packet[4..8].try_into().ok()?),
        template_id: 0,
        skill: u64::from_le_bytes(packet[0x0c..0x14].try_into().ok()?),
        w: i16::from_le_bytes(packet[0x14..0x16].try_into().ok()?),
        x: f32::from_le_bytes(packet[0x16..0x1a].try_into().ok()?),
        y: f32::from_le_bytes(packet[0x1a..0x1e].try_into().ok()?),
        z: f32::from_le_bytes(packet[0x1e..0x22].try_into().ok()?),
        dest_x: f32::from_le_bytes(packet[0x22..0x26].try_into().ok()?),
        dest_y: f32::from_le_bytes(packet[0x26..0x2a].try_into().ok()?),
        dest_z: f32::from_le_bytes(packet[0x2a..0x2e].try_into().ok()?),
        moving: packet[0x2f] != 0,
        target: u64::from_le_bytes(packet[0x31..0x39].try_into().ok()?),
    })
}

/// `C_START_INSTANCE_SKILL` for 115.02. Same id and checksum prefix, then two
/// array headers, the skill key, the shot position and facing.
pub fn parse_instance_skill(packet: &[u8]) -> Option<StartSkill> {
    if packet.len() < 0x38 {
        return None;
    }
    Some(StartSkill {
        id: u32::from_le_bytes(packet[4..8].try_into().ok()?),
        template_id: 0,
        skill: u64::from_le_bytes(packet[0x14..0x1c].try_into().ok()?),
        x: f32::from_le_bytes(packet[0x1c..0x20].try_into().ok()?),
        y: f32::from_le_bytes(packet[0x20..0x24].try_into().ok()?),
        z: f32::from_le_bytes(packet[0x24..0x28].try_into().ok()?),
        w: i16::from_le_bytes(packet[0x28..0x2a].try_into().ok()?),
        dest_x: f32::from_le_bytes(packet[0x2b..0x2f].try_into().ok()?),
        dest_y: f32::from_le_bytes(packet[0x2f..0x33].try_into().ok()?),
        dest_z: f32::from_le_bytes(packet[0x33..0x37].try_into().ok()?),
        moving: false,
        target: 0,
    })
}

/// `S_ACTION_STAGE` for 115.02. The handler reads the body at `+8` (game id),
/// `+0x10` (xyz), `+0x1C` (facing), `+0x1E` (template), `+0x22` (skill key),
/// `+0x2A` (stage), `+0x2E` (speed), `+0x32` (projectile speed), `+0x36` (id),
/// `+0x3E` (moving), `+0x3F` (destination) and `+0x4B` (target).
/// The list header at `+4` stays empty.
pub fn s_action_stage(opcode: u16, game_id: u64, skill: &StartSkill) -> Vec<u8> {
    let mut payload = vec![0u8; 0x4f];
    write_u64(&mut payload, 0x04, game_id);
    write_f32(&mut payload, 0x0c, skill.x);
    write_f32(&mut payload, 0x10, skill.y);
    write_f32(&mut payload, 0x14, skill.z);
    write_u16(&mut payload, 0x18, skill.w as u16);
    write_i32(&mut payload, 0x1a, skill.template_id);
    write_u64(&mut payload, 0x1e, skill.skill);
    write_f32(&mut payload, 0x2a, 1.0);
    write_f32(&mut payload, 0x2e, 1.0);
    write_u32(&mut payload, 0x32, skill.id);
    write_f32(&mut payload, 0x36, 1.0);
    payload[0x3a] = u8::from(skill.moving);
    write_f32(&mut payload, 0x3b, skill.dest_x);
    write_f32(&mut payload, 0x3f, skill.dest_y);
    write_f32(&mut payload, 0x43, skill.dest_z);
    write_u64(&mut payload, 0x47, skill.target);
    frame(opcode, &payload)
}

/// `S_ACTION_END` for 115.02. Game id at `+4`, position at `+0x0C`,
/// facing at `+0x18`, template at `+0x1A`, skill key at `+0x1E`,
/// type at `+0x26` (0 finishes the swing), action id at `+0x2A`.
pub fn s_action_end(opcode: u16, game_id: u64, skill: &StartSkill) -> Vec<u8> {
    let mut payload = vec![0u8; 0x2a];
    write_u64(&mut payload, 0x00, game_id);
    write_f32(&mut payload, 0x08, skill.x);
    write_f32(&mut payload, 0x0c, skill.y);
    write_f32(&mut payload, 0x10, skill.z);
    write_u16(&mut payload, 0x14, skill.w as u16);
    write_i32(&mut payload, 0x16, skill.template_id);
    write_u64(&mut payload, 0x1a, skill.skill);
    write_u32(&mut payload, 0x26, skill.id);
    frame(opcode, &payload)
}

/// `C_PLAYER_LOCATION` as the 115.02 client builds it (RVA `0xeeb4a7`,
/// length `0x2B`). Scratch fills at image `+0x31BEF90` write xyz, facing,
/// look, destination, type, speed, a flag, and a trailing dword.
pub struct PlayerLocation {
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub w: i16,
    pub look: i16,
    pub dest_x: f32,
    pub dest_y: f32,
    pub dest_z: f32,
    pub kind: u32,
    pub speed: u16,
    pub flag: u8,
    pub time: u32,
}

/// Full packet is 43 bytes. Payload starts at `+4`.
pub fn parse_player_location(packet: &[u8]) -> Option<PlayerLocation> {
    if packet.len() < 0x2b {
        return None;
    }
    Some(PlayerLocation {
        x: f32::from_le_bytes(packet[0x04..0x08].try_into().ok()?),
        y: f32::from_le_bytes(packet[0x08..0x0c].try_into().ok()?),
        z: f32::from_le_bytes(packet[0x0c..0x10].try_into().ok()?),
        w: i16::from_le_bytes(packet[0x10..0x12].try_into().ok()?),
        look: i16::from_le_bytes(packet[0x12..0x14].try_into().ok()?),
        dest_x: f32::from_le_bytes(packet[0x14..0x18].try_into().ok()?),
        dest_y: f32::from_le_bytes(packet[0x18..0x1c].try_into().ok()?),
        dest_z: f32::from_le_bytes(packet[0x1c..0x20].try_into().ok()?),
        kind: u32::from_le_bytes(packet[0x20..0x24].try_into().ok()?),
        speed: u16::from_le_bytes(packet[0x24..0x26].try_into().ok()?),
        flag: packet[0x26],
        time: u32::from_le_bytes(packet[0x27..0x2b].try_into().ok()?),
    })
}

/// `S_USER_LOCATION` for 115.02. Handler RVA `0xe94550` reads game id at `+4`,
/// xyz at `+0x0C`, facing words at `+0x18`/`+0x1A`/`+0x1C`, destination at
/// `+0x1E`, type at `+0x2A`, and a flag at `+0x2E`. Client builder length is
/// `0x31` (RVA `0xef7f5c`). Kept for tests and future peer broadcast; the local
/// session does not echo this (see `session` location handling).
#[allow(dead_code)]
pub fn s_user_location(opcode: u16, game_id: u64, loc: &PlayerLocation) -> Vec<u8> {
    let mut payload = vec![0u8; 0x2d];
    write_u64(&mut payload, 0x00, game_id);
    write_f32(&mut payload, 0x08, loc.x);
    write_f32(&mut payload, 0x0c, loc.y);
    write_f32(&mut payload, 0x10, loc.z);
    write_u16(&mut payload, 0x14, loc.w as u16);
    write_u16(&mut payload, 0x16, loc.look as u16);
    write_u16(&mut payload, 0x18, loc.speed);
    write_f32(&mut payload, 0x1a, loc.dest_x);
    write_f32(&mut payload, 0x1e, loc.dest_y);
    write_f32(&mut payload, 0x22, loc.dest_z);
    write_u32(&mut payload, 0x26, loc.kind);
    payload[0x2a] = loc.flag;
    // Trailing word kept zero; client builder writes it after the flag.
    frame(opcode, &payload)
}

/// Character fields needed to build `S_LOGIN` for 115.02.
pub struct LoginUser {
    pub id: u32,
    pub name: String,
    pub gender: i32,
    pub race: i32,
    pub class_id: i32,
    pub appearance: [u8; 8],
    pub second: bool,
    pub appearance2: u32,
    pub details: Vec<u8>,
    pub shape: Vec<u8>,
}

/// `1XXYY` template id used by the 115.02 client.
pub fn template_id(race: i32, gender: i32, class_id: i32) -> i32 {
    let xx = 1 + race * 2 + gender;
    let yy = 1 + class_id;
    10000 + xx * 100 + yy
}

/// Full `S_LOGIN` for protocol 387463. See `protocol/defs/S_LOGIN.1.def`.
pub fn s_login(opcode: u16, user: &LoginUser) -> Vec<u8> {
    // Fixed payload covers packet offsets 0x04..0x141 (ends after trailing unk).
    let mut payload = vec![0u8; 0x13d];
    write_i32(
        &mut payload,
        0x0e,
        template_id(user.race, user.gender, user.class_id),
    );
    write_u64(&mut payload, 0x12, game_id(user.id));
    write_u32(&mut payload, 0x1a, 1); // serverId
    write_u32(&mut payload, 0x1e, user.id); // playerId
    write_i32(&mut payload, 0x22, 0); // actionMode
    payload[0x26] = 1; // alive
    write_i32(&mut payload, 0x27, 0); // status
    write_i32(&mut payload, 0x2b, 60); // walkSpeed
    write_i32(&mut payload, 0x2f, 110); // runSpeed
    payload[0x33..0x3b].copy_from_slice(&user.appearance);
    payload[0x3b] = 1; // visible
    payload[0x3c] = u8::from(user.second);
    write_u16(&mut payload, 0x3d, 1); // level
    write_u32(&mut payload, 0x12d, user.appearance2);
    write_f32(&mut payload, 0x131, 1.0); // scale
                                         // guildLogoId @ 0x135 and unk @ 0x139 stay zero

    let name = utf16_z(&user.name);
    let name_at = (4 + payload.len()) as u16;
    payload.extend_from_slice(&name);
    let details_at = (4 + payload.len()) as u16;
    payload.extend_from_slice(&user.details);
    let shape_at = (4 + payload.len()) as u16;
    payload.extend_from_slice(&user.shape);

    // servants array empty: count=0, offset=0 at payload 0 / packet +4
    write_u16(&mut payload, 0, 0);
    write_u16(&mut payload, 2, 0);
    write_u16(&mut payload, 4, name_at);
    write_u16(&mut payload, 6, details_at);
    write_u16(&mut payload, 8, user.details.len() as u16);
    write_u16(&mut payload, 10, shape_at);
    write_u16(&mut payload, 12, user.shape.len() as u16);
    frame(opcode, &payload)
}

pub fn parse_select_user(packet: &[u8]) -> Option<SelectUser> {
    if packet.len() < 8 {
        return None;
    }
    let id = u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]);
    let unk = packet.get(8).copied().unwrap_or(0);
    Some(SelectUser { id, unk })
}

pub struct SelectUser {
    pub id: u32,
    pub unk: u8,
}

pub fn s_get_user_list(opcode: u16, entries: &[UserListEntry]) -> Vec<u8> {
    let mut payload = user_list_header();
    if entries.is_empty() {
        return frame(opcode, &payload);
    }
    let mut starts = Vec::with_capacity(entries.len());
    for entry in entries {
        let start = 4 + payload.len();
        starts.push(start);
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
        let refs = payload.len();
        payload.extend_from_slice(&[0u8; 16]);
        let fixed = payload.len();
        payload.extend_from_slice(&[0u8; FIXED_LEN]);
        write_fixed(&mut payload, fixed, entry);
        let name_at = (4 + payload.len()) as u16;
        payload.extend_from_slice(&utf16_z(&entry.name));
        let details_at = (4 + payload.len()) as u16;
        payload.extend_from_slice(&entry.details);
        let shape_at = (4 + payload.len()) as u16;
        payload.extend_from_slice(&entry.shape);
        let guild_at = (4 + payload.len()) as u16;
        payload.extend_from_slice(&utf16_z(""));
        write_u16(&mut payload, refs, 0);
        write_u16(&mut payload, refs + 2, 0);
        write_u16(&mut payload, refs + 4, name_at);
        write_u16(&mut payload, refs + 6, details_at);
        write_u16(&mut payload, refs + 8, entry.details.len() as u16);
        write_u16(&mut payload, refs + 10, shape_at);
        write_u16(&mut payload, refs + 12, entry.shape.len() as u16);
        write_u16(&mut payload, refs + 14, guild_at);
    }
    for (index, start) in starts.iter().enumerate() {
        let next = starts.get(index + 1).copied().unwrap_or(0) as u16;
        let at = start - 4;
        write_u16(&mut payload, at, *start as u16);
        write_u16(&mut payload, at + 2, next);
    }
    write_u16(&mut payload, 0, entries.len() as u16);
    write_u16(&mut payload, 2, starts[0] as u16);
    if payload.len() + 4 > u16::MAX as usize {
        return frame(opcode, &user_list_header());
    }
    frame(opcode, &payload)
}

const FIXED_LEN: usize = 456;
const OFF_APPEARANCE: usize = 117;
const OFF_SECOND: usize = 125;
const OFF_SHOW_FACE: usize = 287;
const OFF_NEW: usize = 409;
const OFF_APPEARANCE2: usize = 415;
const OFF_POSITION: usize = 427;

fn user_list_header() -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.push(0);
    payload.extend_from_slice(&0i32.to_le_bytes());
    payload.extend_from_slice(&8i32.to_le_bytes());
    payload.push(1);
    payload.push(0);
    for _ in 0..4 {
        payload.extend_from_slice(&0i32.to_le_bytes());
    }
    payload
}

fn write_fixed(payload: &mut [u8], at: usize, entry: &UserListEntry) {
    write_u32(payload, at, entry.id);
    write_i32(payload, at + 4, entry.lobby_gender);
    write_i32(payload, at + 8, entry.race);
    write_i32(payload, at + 12, entry.class_id);
    write_i32(payload, at + 16, 1);
    write_i64(payload, at + 20, 200);
    write_i32(payload, at + 28, 200);
    payload[at + OFF_APPEARANCE..at + OFF_APPEARANCE + 8].copy_from_slice(&entry.appearance);
    payload[at + OFF_SECOND] = u8::from(entry.second);
    payload[at + OFF_SHOW_FACE] = 1;
    payload[at + OFF_NEW] = 1;
    write_u32(payload, at + OFF_APPEARANCE2, entry.appearance2);
    write_i32(payload, at + OFF_POSITION, entry.position);
}

fn write_u16(buf: &mut [u8], at: usize, value: u16) {
    buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64(buf: &mut [u8], at: usize, value: u64) {
    buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn write_i32(buf: &mut [u8], at: usize, value: i32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_i64(buf: &mut [u8], at: usize, value: i64) {
    buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn write_f32(buf: &mut [u8], at: usize, value: f32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

pub fn parse_username(packet: &[u8]) -> Option<String> {
    if packet.len() < 6 {
        return None;
    }
    let offset = u16::from_le_bytes([packet[4], packet[5]]) as usize;
    if offset < 6 {
        return None;
    }
    read_utf16(packet, offset)
}

pub fn parse_create_user(packet: &[u8]) -> Option<CreateUser> {
    if packet.len() < 40 {
        return None;
    }
    let name_at = u16::from_le_bytes([packet[4], packet[5]]) as usize;
    let details_at = u16::from_le_bytes([packet[6], packet[7]]) as usize;
    let details_len = u16::from_le_bytes([packet[8], packet[9]]) as usize;
    let shape_at = u16::from_le_bytes([packet[10], packet[11]]) as usize;
    let shape_len = u16::from_le_bytes([packet[12], packet[13]]) as usize;
    let gender = i32::from_le_bytes([packet[14], packet[15], packet[16], packet[17]]);
    let race = i32::from_le_bytes([packet[18], packet[19], packet[20], packet[21]]);
    let class_id = i32::from_le_bytes([packet[22], packet[23], packet[24], packet[25]]);
    let mut appearance = [0u8; 8];
    appearance.copy_from_slice(&packet[26..34]);
    let second = packet[34] != 0;
    let appearance2 = u32::from_le_bytes([packet[35], packet[36], packet[37], packet[38]]);
    let random_name = packet[39] != 0;
    if name_at < 40 {
        return None;
    }
    let name = read_utf16(packet, name_at)?;
    let details = read_bytes(packet, details_at, details_len)?;
    let shape = read_bytes(packet, shape_at, shape_len)?;
    Some(CreateUser {
        name,
        gender,
        race,
        class_id,
        appearance,
        second,
        appearance2,
        random_name,
        details,
        shape,
    })
}

fn read_bytes(packet: &[u8], offset: usize, len: usize) -> Option<Vec<u8>> {
    if len == 0 {
        return Some(Vec::new());
    }
    let end = offset.checked_add(len)?;
    if end > packet.len() {
        return None;
    }
    Some(packet[offset..end].to_vec())
}

fn read_utf16(packet: &[u8], offset: usize) -> Option<String> {
    if offset >= packet.len() {
        return None;
    }
    let mut units = Vec::new();
    let mut index = offset;
    while index + 1 < packet.len() {
        let unit = u16::from_le_bytes([packet[index], packet[index + 1]]);
        index += 2;
        if unit == 0 {
            return String::from_utf16(&units).ok();
        }
        if units.len() == 64 {
            return None;
        }
        units.push(unit);
    }
    None
}

pub struct LoginRequest {
    pub language: u32,
    pub ticket: Vec<u8>,
}

pub fn parse_login(packet: &[u8]) -> Option<LoginRequest> {
    // C_LOGIN_ARBITER.2, offsets from the start of the packet:
    // string name, bytes ticket, int32, byte, uint32 language, int32 patch.
    if packet.len() < 23 {
        return None;
    }
    let ticket_at = u16::from_le_bytes([packet[6], packet[7]]) as usize;
    let ticket_len = u16::from_le_bytes([packet[8], packet[9]]) as usize;
    let language = u32::from_le_bytes([packet[15], packet[16], packet[17], packet[18]]);
    let ticket_end = ticket_at.checked_add(ticket_len)?;
    if ticket_end > packet.len() {
        return None;
    }
    Some(LoginRequest {
        language,
        ticket: packet[ticket_at..ticket_end].to_vec(),
    })
}

pub fn ticket_matches(presented: &[u8], expected: &str) -> bool {
    let ascii = expected.as_bytes();
    if presented == ascii || presented.strip_suffix(&[0]) == Some(ascii) {
        return true;
    }
    let wide = utf16_z(expected);
    let wide_body = &wide[..wide.len().saturating_sub(2)];
    presented == wide_body || presented == wide.as_slice()
}

fn utf16_z(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[derive(Debug)]
pub enum Take {
    NeedMore,
    Frame(Vec<u8>),
    BadLength(u16),
}

pub fn next_frame(buffer: &mut Vec<u8>) -> Take {
    if buffer.len() < 4 {
        return Take::NeedMore;
    }
    let len = u16::from_le_bytes([buffer[0], buffer[1]]);
    if len < 4 {
        return Take::BadLength(len);
    }
    if buffer.len() < len as usize {
        return Take::NeedMore;
    }
    Take::Frame(buffer.drain(..len as usize).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_constant_is_visible_in_a_check_packet() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u16.to_le_bytes());
        payload.extend_from_slice(&8u16.to_le_bytes());
        payload.extend_from_slice(&8u16.to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&0i32.to_le_bytes());
        payload.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        let packet = frame(19900, &payload);
        assert!(contains_version(&packet));
    }

    #[test]
    fn frames_split_across_reads() {
        let first = frame(1, &[9, 9]);
        let second = frame(2, &[7]);
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&first[..3]);
        assert!(matches!(next_frame(&mut buffer), Take::NeedMore));
        buffer.extend_from_slice(&first[3..]);
        buffer.extend_from_slice(&second[..1]);
        match next_frame(&mut buffer) {
            Take::Frame(got) => assert_eq!(got, first),
            other => panic!("first frame: {other:?}"),
        }
        assert!(matches!(next_frame(&mut buffer), Take::NeedMore));
        buffer.extend_from_slice(&second[1..]);
        match next_frame(&mut buffer) {
            Take::Frame(got) => assert_eq!(got, second),
            other => panic!("second frame: {other:?}"),
        }
    }

    #[test]
    fn ticket_accepts_the_exact_ascii_or_utf16_form() {
        assert!(ticket_matches(b"abc", "abc"));
        assert!(ticket_matches(b"abc\0", "abc"));
        assert!(ticket_matches(&[b'a', 0, b'b', 0, b'c', 0], "abc"));
        let mut wide = vec![b'a', 0, b'b', 0, b'c', 0];
        wide.extend_from_slice(&0u16.to_le_bytes());
        assert!(ticket_matches(&wide, "abc"));
        assert!(!ticket_matches(b"ab", "abc"));
        assert!(!ticket_matches(b"xxabcxx", "abc"));
        assert!(!ticket_matches(b"abc!", "abc"));
    }

    #[test]
    fn login_reads_the_version_two_layout() {
        let name = utf16_z("dev");
        let ticket = b"18e22b7afcb379f8";
        let mut payload = vec![0u8; 19];
        let name_at = (4 + payload.len()) as u16;
        let ticket_at = name_at + name.len() as u16;
        payload[0..2].copy_from_slice(&name_at.to_le_bytes());
        payload[2..4].copy_from_slice(&ticket_at.to_le_bytes());
        payload[4..6].copy_from_slice(&(ticket.len() as u16).to_le_bytes());
        payload[11..15].copy_from_slice(&6u32.to_le_bytes());
        payload[15..19].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        payload.extend_from_slice(&name);
        payload.extend_from_slice(ticket);
        let packet = frame(40075, &payload);
        assert_eq!(packet.len(), 47);
        let parsed = parse_login(&packet).unwrap();
        assert_eq!(parsed.language, 6);
        assert_eq!(parsed.ticket, ticket);
    }

    #[test]
    fn login_rejects_a_ticket_range_past_the_packet() {
        let mut payload = vec![0u8; 19];
        payload[4..6].copy_from_slice(&50u16.to_le_bytes());
        assert!(parse_login(&frame(40075, &payload)).is_none());
    }

    fn sample_entry(name: &str, gender: i32, position: i32) -> UserListEntry {
        UserListEntry {
            id: position as u32,
            name: name.into(),
            lobby_gender: gender,
            race: 4,
            class_id: 5,
            appearance: [1, 2, 3, 4, 5, 6, 7, 8],
            second: false,
            appearance2: 11,
            details: vec![9, 9],
            shape: vec![8],
            position,
        }
    }

    #[test]
    fn empty_user_list_keeps_the_header_only() {
        let packet = s_get_user_list(39197, &[]);
        assert_eq!(packet.len(), 4 + 31);
        assert_eq!(&packet[4..8], &[0, 0, 0, 0]);
        assert_eq!(&packet[13..17], &8i32.to_le_bytes());
        assert_eq!(packet[17], 1);
        assert_eq!(packet[18], 0);
    }

    #[test]
    fn user_list_links_characters_and_echoes_appearance() {
        let packet = s_get_user_list(
            39197,
            &[sample_entry("Mira", 1, 1), sample_entry("Arn", 2, 2)],
        );
        let count = u16::from_le_bytes([packet[4], packet[5]]);
        let offset = u16::from_le_bytes([packet[6], packet[7]]) as usize;
        assert_eq!(count, 2);
        let here = u16::from_le_bytes([packet[offset], packet[offset + 1]]) as usize;
        let next = u16::from_le_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        assert_eq!(here, offset);
        assert_ne!(next, 0);
        let name_at = u16::from_le_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        assert_eq!(&packet[name_at..name_at + 2], &('M' as u16).to_le_bytes());
        let fixed = offset + 20;
        assert_eq!(&packet[fixed + 4..fixed + 8], &1i32.to_le_bytes());
        assert_eq!(&packet[fixed + 117..fixed + 125], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(packet[fixed + 409], 1);
        assert_eq!(&packet[fixed + 427..fixed + 431], &1i32.to_le_bytes());
        let second_here = u16::from_le_bytes([packet[next], packet[next + 1]]) as usize;
        let second_next = u16::from_le_bytes([packet[next + 2], packet[next + 3]]);
        assert_eq!(second_here, next);
        assert_eq!(second_next, 0);
        assert_eq!(
            &packet[next + 20 + 427..next + 20 + 431],
            &2i32.to_le_bytes()
        );
    }

    #[test]
    fn create_user_reads_the_fixed_header_then_blobs() {
        let name = utf16_z("Mira");
        let details = [4u8, 5, 6];
        let shape = [7u8, 8];
        let mut payload = vec![0u8; 36];
        let name_at = (4 + payload.len()) as u16;
        payload.extend_from_slice(&name);
        let details_at = (4 + payload.len()) as u16;
        payload.extend_from_slice(&details);
        let shape_at = (4 + payload.len()) as u16;
        payload.extend_from_slice(&shape);
        payload[0..2].copy_from_slice(&name_at.to_le_bytes());
        payload[2..4].copy_from_slice(&details_at.to_le_bytes());
        payload[4..6].copy_from_slice(&(details.len() as u16).to_le_bytes());
        payload[6..8].copy_from_slice(&shape_at.to_le_bytes());
        payload[8..10].copy_from_slice(&(shape.len() as u16).to_le_bytes());
        payload[10..14].copy_from_slice(&1i32.to_le_bytes());
        payload[14..18].copy_from_slice(&4i32.to_le_bytes());
        payload[18..22].copy_from_slice(&5i32.to_le_bytes());
        payload[22..30].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        payload[31..35].copy_from_slice(&11u32.to_le_bytes());
        payload[35] = 1;
        let parsed = parse_create_user(&frame(1, &payload)).unwrap();
        assert_eq!(parsed.name, "Mira");
        assert_eq!(parsed.gender, 1);
        assert_eq!(parsed.race, 4);
        assert_eq!(parsed.class_id, 5);
        assert_eq!(parsed.appearance, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(parsed.appearance2, 11);
        assert!(parsed.random_name);
        assert_eq!(parsed.details, details);
        assert_eq!(parsed.shape, shape);
    }

    #[test]
    fn create_user_rejects_a_blob_past_the_packet() {
        let mut payload = vec![0u8; 36];
        payload[4..6].copy_from_slice(&80u16.to_le_bytes());
        assert!(parse_create_user(&frame(1, &payload)).is_none());
    }

    #[test]
    fn username_reads_one_string() {
        let name = utf16_z("Mira");
        let mut payload = vec![0u8; 2];
        let at = (4 + payload.len()) as u16;
        payload[0..2].copy_from_slice(&at.to_le_bytes());
        payload.extend_from_slice(&name);
        assert_eq!(parse_username(&frame(1, &payload)).as_deref(), Some("Mira"));
        assert!(parse_username(&frame(1, &[0, 0])).is_none());
    }

    #[test]
    fn login_result_follows_the_def() {
        let denied = s_login_arbiter(43140, false, 6);
        let accepted = s_login_arbiter(43140, true, 6);
        assert_eq!(denied[4], 0);
        assert_eq!(accepted[4], 1);
        assert_eq!(&denied[14..18], &6u32.to_le_bytes());
        assert_eq!(&accepted[14..18], &6u32.to_le_bytes());
    }

    #[test]
    fn template_id_follows_1xxyy() {
        // human male warrior
        assert_eq!(template_id(0, 0, 0), 10101);
        // castanic female sorcerer: XX=1+3*2+1=8, YY=1+4=5
        assert_eq!(template_id(3, 1, 4), 10805);
    }

    #[test]
    fn s_login_puts_name_and_ids_at_client_offsets() {
        let user = LoginUser {
            id: 7,
            name: "ete".into(),
            gender: 0,
            race: 0,
            class_id: 0,
            appearance: [1, 2, 3, 4, 5, 6, 7, 8],
            second: false,
            appearance2: 3,
            details: vec![9, 10],
            shape: vec![11],
        };
        let packet = s_login(37454, &user);
        assert_eq!(&packet[0x12..0x16], &10101i32.to_le_bytes());
        assert_eq!(&packet[0x16..0x1e], &game_id(7).to_le_bytes());
        assert_eq!(&packet[0x22..0x26], &7u32.to_le_bytes());
        assert_eq!(packet[0x2a], 1);
        assert_eq!(&packet[0x37..0x3f], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&packet[0x41..0x43], &1u16.to_le_bytes());
        assert_eq!(&packet[0x131..0x135], &3u32.to_le_bytes());
        assert_eq!(&packet[0x135..0x139], &1.0f32.to_le_bytes());
        let name_at = u16::from_le_bytes([packet[8], packet[9]]) as usize;
        assert_eq!(&packet[name_at..name_at + 2], &('e' as u16).to_le_bytes());
        let details_at = u16::from_le_bytes([packet[0xa], packet[0xb]]) as usize;
        let details_len = u16::from_le_bytes([packet[0xc], packet[0xd]]) as usize;
        assert_eq!(&packet[details_at..details_at + details_len], &[9, 10]);
    }

    #[test]
    fn s_spawn_me_matches_client_offsets() {
        let packet = s_spawn_me(64411, game_id(1), 1.5, 2.5, 3.5, 90);
        assert_eq!(packet.len(), 4 + 24);
        assert_eq!(&packet[4..12], &game_id(1).to_le_bytes());
        assert_eq!(&packet[0xc..0x10], &1.5f32.to_le_bytes());
        assert_eq!(&packet[0x10..0x14], &2.5f32.to_le_bytes());
        assert_eq!(&packet[0x14..0x18], &3.5f32.to_le_bytes());
        assert_eq!(&packet[0x18..0x1a], &90i16.to_le_bytes());
        assert_eq!(packet[0x1a], 1);
        assert_eq!(packet[0x1b], 1);
    }

    #[test]
    fn s_player_stat_update_fills_hp_mp_and_re() {
        let packet = s_player_stat_update(59898);
        assert_eq!(packet.len(), 4 + 0x16b);
        assert_eq!(i64::from_le_bytes(packet[4..12].try_into().unwrap()), 1000);
        assert_eq!(
            i64::from_le_bytes(packet[0x18..0x20].try_into().unwrap()),
            1000
        );
        assert_eq!(
            i32::from_le_bytes(packet[0x0c..0x10].try_into().unwrap()),
            1000
        );
        assert_eq!(
            i32::from_le_bytes(packet[0x20..0x24].try_into().unwrap()),
            1000
        );
        assert_eq!(
            i32::from_le_bytes(packet[0x11b..0x11f].try_into().unwrap()),
            1000
        );
        assert_eq!(
            i32::from_le_bytes(packet[0x11f..0x123].try_into().unwrap()),
            1000
        );
        assert_eq!(packet[0x10a], 1);
    }

    #[test]
    fn s_skill_list_links_ids_the_handler_walks() {
        let packet = s_skill_list(36388, &[10100, 60100]);
        assert_eq!(
            u16::from_le_bytes(packet[0..2].try_into().unwrap()) as usize,
            packet.len()
        );
        assert_eq!(u16::from_le_bytes(packet[4..6].try_into().unwrap()), 2);
        let first = u16::from_le_bytes(packet[6..8].try_into().unwrap()) as usize;
        assert!(packet.len() >= first + 0x0d);
        assert_eq!(
            u16::from_le_bytes(packet[first..first + 2].try_into().unwrap()) as usize,
            first
        );
        let next = u16::from_le_bytes(packet[first + 2..first + 4].try_into().unwrap()) as usize;
        assert_eq!(
            u64::from_le_bytes(packet[first + 4..first + 12].try_into().unwrap()),
            10100
        );
        assert_eq!(packet[first + 12], 1);
        assert_eq!(
            u16::from_le_bytes(packet[next..next + 2].try_into().unwrap()) as usize,
            next
        );
        assert_eq!(
            u16::from_le_bytes(packet[next + 2..next + 4].try_into().unwrap()),
            0
        );
        assert_eq!(
            u64::from_le_bytes(packet[next + 4..next + 12].try_into().unwrap()),
            60100
        );
        assert_eq!(packet[next + 12], 1);
    }

    #[test]
    fn action_stage_echoes_the_skill_the_client_started() {
        let mut request = vec![0u8; 0x3a];
        request[4..8].copy_from_slice(&7u32.to_le_bytes());
        request[8..12].copy_from_slice(&11013i32.to_le_bytes());
        request[0x0c..0x14].copy_from_slice(&10100u64.to_le_bytes());
        request[0x14..0x16].copy_from_slice(&90i16.to_le_bytes());
        request[0x16..0x1a].copy_from_slice(&1.0f32.to_le_bytes());
        request[0x1a..0x1e].copy_from_slice(&2.0f32.to_le_bytes());
        request[0x1e..0x22].copy_from_slice(&3.0f32.to_le_bytes());
        request[0x22..0x26].copy_from_slice(&4.0f32.to_le_bytes());
        request[0x2f] = 1;
        request[0x31..0x39].copy_from_slice(&99u64.to_le_bytes());
        let mut skill = parse_start_skill(&request).unwrap();
        skill.template_id = 11013;
        let stage = s_action_stage(39877, game_id(4), &skill);
        let end = s_action_end(50613, game_id(4), &skill);
        assert_eq!(&stage[8..16], &game_id(4).to_le_bytes());
        assert_eq!(&stage[0x10..0x14], &1.0f32.to_le_bytes());
        assert_eq!(&stage[0x1c..0x1e], &90i16.to_le_bytes());
        assert_eq!(&stage[0x1e..0x22], &11013i32.to_le_bytes());
        assert_eq!(&stage[0x22..0x2a], &10100u64.to_le_bytes());
        assert_eq!(&stage[0x2a..0x2e], &0i32.to_le_bytes());
        assert_eq!(&stage[0x36..0x3a], &7u32.to_le_bytes());
        assert_eq!(stage[0x3e], 1);
        assert_eq!(&stage[0x4b..0x53], &99u64.to_le_bytes());
        assert_eq!(&end[4..12], &game_id(4).to_le_bytes());
        assert_eq!(&end[0x1e..0x26], &10100u64.to_le_bytes());
        assert_eq!(&end[0x26..0x2a], &0i32.to_le_bytes());
        assert_eq!(&end[0x2a..0x2e], &7u32.to_le_bytes());

        let mut shot = vec![0u8; 72];
        shot[0x14..0x1c].copy_from_slice(&60100u64.to_le_bytes());
        shot[0x1c..0x20].copy_from_slice(&8.0f32.to_le_bytes());
        let instance = parse_instance_skill(&shot).unwrap();
        assert_eq!(instance.skill, 60100);
        assert_eq!(instance.x, 8.0);
    }

    #[test]
    fn player_location_round_trips_hydra_offsets() {
        let mut packet = vec![0u8; 0x2b];
        packet[0..2].copy_from_slice(&0x2bu16.to_le_bytes());
        packet[2..4].copy_from_slice(&50765u16.to_le_bytes());
        packet[0x04..0x08].copy_from_slice(&88029.71f32.to_le_bytes());
        packet[0x08..0x0c].copy_from_slice(&(-5677.01f32).to_le_bytes());
        packet[0x0c..0x10].copy_from_slice(&1072.84f32.to_le_bytes());
        packet[0x10..0x12].copy_from_slice(&90i16.to_le_bytes());
        packet[0x12..0x14].copy_from_slice(&45i16.to_le_bytes());
        packet[0x14..0x18].copy_from_slice(&88030.0f32.to_le_bytes());
        packet[0x18..0x1c].copy_from_slice(&(-5678.0f32).to_le_bytes());
        packet[0x1c..0x20].copy_from_slice(&1073.0f32.to_le_bytes());
        packet[0x20..0x24].copy_from_slice(&7u32.to_le_bytes());
        packet[0x24..0x26].copy_from_slice(&110u16.to_le_bytes());
        packet[0x26] = 0;
        packet[0x27..0x2b].copy_from_slice(&1234u32.to_le_bytes());
        let loc = parse_player_location(&packet).unwrap();
        assert_eq!(loc.w, 90);
        assert_eq!(loc.look, 45);
        assert_eq!(loc.kind, 7);
        assert_eq!(loc.speed, 110);
        assert_eq!(loc.time, 1234);
        let echo = s_user_location(42667, game_id(3), &loc);
        assert_eq!(echo.len(), 0x31);
        assert_eq!(&echo[4..12], &game_id(3).to_le_bytes());
        assert_eq!(&echo[0x0c..0x10], &88029.71f32.to_le_bytes());
        assert_eq!(&echo[0x18..0x1a], &90u16.to_le_bytes());
        assert_eq!(&echo[0x1a..0x1c], &45u16.to_le_bytes());
        assert_eq!(&echo[0x1c..0x1e], &110u16.to_le_bytes());
        assert_eq!(&echo[0x1e..0x22], &88030.0f32.to_le_bytes());
        assert_eq!(&echo[0x2a..0x2e], &7u32.to_le_bytes());
        assert_eq!(echo[0x2e], 0);
    }
}
