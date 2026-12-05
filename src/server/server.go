	"fire_starter/src/api"
func WithRunner(r scanRunner) Option   { return func(s *Server) { s.runner = r } }
func WithSelf(path string) Option      { return func(s *Server) { s.self = path } }
func WithToken(tok string) Option      { return func(s *Server) { s.token = tok } }
func WithHost(host string) Option      { return func(s *Server) { s.bindHost = host } }
func WithReportsDir(dir string) Option { return func(s *Server) { s.reportsDir = dir } }