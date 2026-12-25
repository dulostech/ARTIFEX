package locale

func init() {
	for _, item := range [][2]string{
		{"c2 task token is revoked", "C2 任務權杖已撤銷"},
		{"c2 task token is invalid", "C2 任務權杖無效"},
		{"c2 token master key is unavailable", "C2 權杖主金鑰不可用"},
		{"c2 task token cannot be decrypted", "無法解密 C2 任務權杖"},
		{"c2 session not found", "找不到 C2 工作階段"},
		{"max_sessions must be between 1 and 16", "max_sessions 必須介於 1 與 16 之間"},
	} {
		Register(item[0], item[0])
		RegisterZH(item[0], item[1])
	}
}
