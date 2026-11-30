# Records docs/demo.gif with vhs (https://github.com/charmbracelet/vhs).
# Before running: a local Postgres with `orders` and `users` tables, a read-only role
# agent_ro (SELECT on both), and pgleash in front of it:
#   pgleash --upstream "postgres://agent_ro@127.0.0.1:55432/app?sslmode=disable" --token demo --deny-column email
# Then: vhs docs/demo.tape

Output docs/demo.gif

Set Shell "bash"
Set FontSize 16
Set Width 1140
Set Height 400
Set Padding 24
Set TypingSpeed 45ms
Set Theme "Catppuccin Mocha"

Hide
Type "export PS1='$ ' PSQLRC=/dev/null PATH=/opt/homebrew/opt/libpq/bin:$PATH && clear"
Enter
Sleep 500ms
Show

Type "psql -q postgres://agent:demo@127.0.0.1:6433/app"
Sleep 400ms
Enter
Sleep 1s

Type "SELECT count(*) FROM orders;"
Sleep 300ms
Enter
Sleep 1.5s

Type "DELETE FROM orders;"
Sleep 300ms
Enter
Sleep 2.5s

Type "DROP TABLE users;"
Sleep 300ms
Enter
Sleep 2.5s

Type "SELECT name, email FROM users LIMIT 3;"
Sleep 300ms
Enter
Sleep 3.5s
