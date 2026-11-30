package core

import "fmt"

// Migrate 按版本链升级状态。新增结构版本时在此追加 case。
// 返回 (原版本, 是否发生迁移, 错误)。
func Migrate(st *State) (int, bool, error) {
	from := st.SchemaVersion
	if from < 0 {
		from = 0
	}
	if from > CurrentSchema {
		return from, false, fmt.Errorf("配置版本 v%d 高于当前应用支持的 v%d，请升级应用", from, CurrentSchema)
	}
	for v := from; v < CurrentSchema; v++ {
		switch v {
		case 0:
			// v0 -> v1：补齐默认值与空切片；v0 没有独立结构，Normalize 即可。
		case 1:
			// v1 -> v2：反代新增「保留原始 Host」，默认开启。
			// v1 之前把 Host 强制改成后端地址，Gitea / GitLab 等依赖 Host
			// 生成链接的服务会检测到内网地址并告警；此处为存量路由一次性打开透传。
			for i := range st.Routes {
				st.Routes[i].PreserveHost = true
			}
		default:
			return from, false, fmt.Errorf("缺少 v%d -> v%d 的迁移逻辑", v, v+1)
		}
	}
	st.SchemaVersion = CurrentSchema
	st.Normalize()
	return from, from != CurrentSchema, nil
}
