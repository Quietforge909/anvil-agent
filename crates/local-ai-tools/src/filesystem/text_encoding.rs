//! Strict BOM-based text decoding. No heuristic guessing or file mutation.
pub(crate) fn decode(bytes:&[u8])->Option<(String,&'static str)> {
    if let Some(body)=bytes.strip_prefix(&[0xef,0xbb,0xbf]) {
        return String::from_utf8(body.to_vec()).ok().map(|s|(s,"utf-8-bom"));
    }
    let (body,le,label)=if let Some(b)=bytes.strip_prefix(&[0xff,0xfe]) {(b,true,"utf-16le")}
        else if let Some(b)=bytes.strip_prefix(&[0xfe,0xff]) {(b,false,"utf-16be")}
        else {return String::from_utf8(bytes.to_vec()).ok().map(|s|(s,"utf-8"));};
    if body.len()%2!=0{return None;}
    let units=body.chunks_exact(2).map(|p|if le {u16::from_le_bytes([p[0],p[1]])}else{u16::from_be_bytes([p[0],p[1]])}).collect::<Vec<_>>();
    String::from_utf16(&units).ok().map(|s|(s,label))
}
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn bom_decoding_is_strict_and_preserves_unicode() {
        let text="CSV Ω 🌟\r\n";
        for le in [true,false] {let mut raw=if le{vec![255,254]}else{vec![254,255]};for u in text.encode_utf16(){raw.extend(if le{u.to_le_bytes()}else{u.to_be_bytes()});}assert_eq!(decode(&raw).unwrap().0,text);}
        assert_eq!(decode(b"\xef\xbb\xbfhello").unwrap().0,"hello");
        assert!(decode(&[255,254,0]).is_none());assert!(decode(&[255,254,0,216]).is_none());
    }
}
