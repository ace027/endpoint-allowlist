/// The name that a program's maker recorded in it, which stays when the file is
/// renamed.
pub fn original_name(path: &Path) -> Option<String> {
    // Without this Windows may answer from a separate language file, which it
    // finds by the program's current name.
    const NEUTRAL: u32 = FILE_VER_GET_NEUTRAL;
    let path = wide(path);
    // SAFETY: the buffer is as long as stated, and the pointers that come back
    // lead into it.
    unsafe {
        let mut unused = 0;
        let length = GetFileVersionInfoSizeExW(NEUTRAL, path.as_ptr(), &mut unused);
        let mut information = vec![0u8; length as usize];
        if length == 0
            || GetFileVersionInfoExW(
                NEUTRAL,
                path.as_ptr(),
                0,
                length,
                information.as_mut_ptr().cast(),
            ) == 0
        {
            return None;
        }
        let query = |what: &str| {
            let (mut found, mut units) = (null_mut(), 0);
            let done = VerQueryValueW(
                information.as_ptr().cast(),
                wide(what).as_ptr(),
                &mut found,
                &mut units,
            );
            (done != 0 && units > 0).then_some((found, units as usize))
        };
        let (languages, bytes) = query(r"\VarFileInfo\Translation")?;
        let languages = std::slice::from_raw_parts(languages.cast::<[u16; 2]>(), bytes / 4);
        languages.iter().find_map(|[language, page]| {
            let block = format!(r"\StringFileInfo\{language:04x}{page:04x}\OriginalFilename");
            let (text, units) = query(&block)?;
            let text = std::slice::from_raw_parts(text.cast::<u16>(), units);
            let text = String::from_utf16_lossy(text);
            Some(text.trim_end_matches('\0').trim().to_owned())
        })
    }
}
