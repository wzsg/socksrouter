package main

import "encoding/base64"

type generatedUser struct {
	Name, Password string
}

// The caller holds the app lock and commits the entire batch in one save.
func (a *App) generateUsers(template User, count int) []generatedUser {
	names := make(map[string]bool, len(a.Users)+count)
	for _, u := range a.Users {
		names[u.Name] = true
	}
	template.Used = 0
	template.Period = period(template.Cycle)
	created := make([]generatedUser, 0, count)
	for len(created) < count {
		name := "u_" + base64.RawURLEncoding.EncodeToString(random(8))
		if names[name] {
			continue
		}
		names[name] = true
		password := base64.RawURLEncoding.EncodeToString(random(18))
		a.Next++
		template.ID = a.Next
		template.Name = name
		a.Users[template.ID] = template
		a.Passwords[template.ID] = password
		created = append(created, generatedUser{name, password})
	}
	return created
}
