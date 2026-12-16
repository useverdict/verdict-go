package db

// UUIDParameter preserves exact identity when binding a PostgreSQL UUID.
func UUIDParameter(text string) any {
	if ValidUUID(text) {
		return text
	}
	return nil
}

func ValidUUID(text string) bool {
	if len(text) != 36 {
		return false
	}
	for i := range len(text) {
		c := text[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}
