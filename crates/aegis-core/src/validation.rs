use crate::error::{IpcError, IpcResult};

pub const MAX_REQUEST_ID_LENGTH: usize = 64;
pub const MAX_EXECUTABLE_PATH_LENGTH: usize = 260;
pub const MIN_PIN_LENGTH: usize = 6;
pub const MAX_PIN_LENGTH: usize = 12;
pub const MIN_NICKNAME_LENGTH: usize = 2;
pub const MAX_NICKNAME_LENGTH: usize = 48;
pub const MAX_ROOM_GROUP_LENGTH: usize = 32;
pub const MAX_DEVICE_NOTES_LENGTH: usize = 240;
pub const MAX_DEVICE_ID_LENGTH: usize = 128;
pub const MIN_RETENTION_DAYS: u32 = 7;
pub const MAX_RETENTION_DAYS: u32 = 90;
pub const MIN_IDLE_TIMEOUT_MINUTES: u32 = 1;
pub const MAX_IDLE_TIMEOUT_MINUTES: u32 = 120;

pub fn validate_request_id(raw_value: &str) -> IpcResult<()> {
    validate_safe_identifier(raw_value, MAX_REQUEST_ID_LENGTH)
}

pub fn validate_safe_identifier(raw_value: &str, max_length: usize) -> IpcResult<()> {
    if raw_value.is_empty() || raw_value.len() > max_length {
        return Err(IpcError::invalid_input());
    }

    let all_allowed = raw_value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');

    if !all_allowed {
        return Err(IpcError::invalid_input());
    }

    Ok(())
}

pub fn validate_device_id(raw_value: &str) -> IpcResult<()> {
    if raw_value.len() < 3 || raw_value.len() > MAX_DEVICE_ID_LENGTH {
        return Err(IpcError::invalid_input());
    }

    let all_allowed = raw_value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b':'
    });

    if !all_allowed {
        return Err(IpcError::invalid_input());
    }

    Ok(())
}

pub fn validate_pin_format(pin: &str) -> IpcResult<()> {
    let byte_len = pin.len();
    if !(MIN_PIN_LENGTH..=MAX_PIN_LENGTH).contains(&byte_len) {
        return Err(IpcError::invalid_input());
    }

    let all_valid = pin
        .bytes()
        .all(|byte| byte.is_ascii_graphic() && !byte.is_ascii_whitespace());

    if !all_valid {
        return Err(IpcError::invalid_input());
    }

    Ok(())
}

pub fn validate_network_nickname(raw_nickname: &str) -> IpcResult<String> {
    let trimmed = raw_nickname.trim();
    let char_count = trimmed.chars().count();
    if !(MIN_NICKNAME_LENGTH..=MAX_NICKNAME_LENGTH).contains(&char_count) {
        return Err(IpcError::invalid_input());
    }

    let valid_chars = trimmed.chars().all(|ch| {
        ch.is_alphanumeric()
            || ch == ' '
            || ch == '-'
            || ch == '_'
            || ch == '.'
            || ch == '('
            || ch == ')'
    });

    if !valid_chars {
        return Err(IpcError::invalid_input());
    }

    Ok(trimmed.to_owned())
}

pub fn validate_optional_device_nickname(raw: Option<&str>) -> IpcResult<Option<String>> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let count = trimmed.chars().count();
    if count > MAX_NICKNAME_LENGTH {
        return Err(IpcError::invalid_input());
    }
    let valid = trimmed.chars().all(|ch| {
        ch.is_alphanumeric()
            || ch == ' '
            || ch == '-'
            || ch == '_'
            || ch == '.'
            || ch == '('
            || ch == ')'
            || ch == '\''
    });
    if !valid {
        return Err(IpcError::invalid_input());
    }
    Ok(Some(trimmed.to_owned()))
}

pub fn validate_optional_room_group(raw: Option<&str>) -> IpcResult<Option<String>> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let count = trimmed.chars().count();
    if count > MAX_ROOM_GROUP_LENGTH {
        return Err(IpcError::invalid_input());
    }
    let valid = trimmed
        .chars()
        .all(|ch| ch.is_alphanumeric() || ch == ' ' || ch == '-' || ch == '_' || ch == '/');
    if !valid {
        return Err(IpcError::invalid_input());
    }
    Ok(Some(trimmed.to_owned()))
}

pub fn validate_optional_device_notes(raw: Option<&str>) -> IpcResult<Option<String>> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let count = trimmed.chars().count();
    if count > MAX_DEVICE_NOTES_LENGTH {
        return Err(IpcError::invalid_input());
    }
    let valid = trimmed
        .chars()
        .all(|ch| !ch.is_control() && ch != '<' && ch != '>' && ch != '\0');
    if !valid {
        return Err(IpcError::invalid_input());
    }
    Ok(Some(trimmed.to_owned()))
}

pub fn validate_retention_days(days: u32) -> IpcResult<()> {
    if !(MIN_RETENTION_DAYS..=MAX_RETENTION_DAYS).contains(&days) {
        return Err(IpcError::invalid_input());
    }
    Ok(())
}

pub fn validate_idle_timeout_minutes(minutes: u32) -> IpcResult<()> {
    if !(MIN_IDLE_TIMEOUT_MINUTES..=MAX_IDLE_TIMEOUT_MINUTES).contains(&minutes) {
        return Err(IpcError::invalid_input());
    }
    Ok(())
}

pub fn validate_canonical_local_executable_syntax(path_value: &str) -> IpcResult<()> {
    if path_value.is_empty() || path_value.len() > MAX_EXECUTABLE_PATH_LENGTH {
        return Err(IpcError::invalid_input());
    }

    if path_value.contains('\0')
        || path_value.starts_with(r"\\")
        || path_value.starts_with('/')
        || path_value.contains("..")
    {
        return Err(IpcError::invalid_input());
    }

    let bytes = path_value.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(IpcError::invalid_input());
    }

    if !path_value.to_ascii_lowercase().ends_with(".exe") {
        return Err(IpcError::invalid_input());
    }

    Ok(())
}
