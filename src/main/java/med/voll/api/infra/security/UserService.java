package med.voll.api.infra.security;

import jakarta.validation.ValidationException;
import med.voll.api.domain.usuario.DadosAutenticacao;
import med.voll.api.domain.usuario.Role;
import med.voll.api.domain.usuario.Usuario;
import med.voll.api.domain.usuario.UsuarioRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;


@Service
public class UserService implements UserDetailsService {

    @Autowired
    private UsuarioRepository userRepository;
    @Autowired
    private AuthenticationManager authenticationManager;
    @Autowired
    private TokenService tokenService;
    @Autowired
    private PasswordEncoder passwordEncoder;

    @Override
    @Transactional
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        var user = userRepository.findByUsername(username.toLowerCase())
                .orElseThrow(() -> new UsernameNotFoundException("Usuário não encontrado: " + username));
        return new UserAuthenticated(user);
    }

    @Transactional
    public Usuario createAccount(DadosAutenticacao dto) {
        var role = Role.USER;
        String username = dto.login().toLowerCase();
        if (userRepository.existsByUsername(username)) {
            throw new ValidationException ("E-mail já cadastrado");
        }

        var saved = userRepository.save(new Usuario(
                username,
                passwordEncoder.encode(dto.senha()),
                role
        ));
        return saved;
    }

    public DadosTokenJWT login (DadosAutenticacao dto) {
        var credentials = new UsernamePasswordAuthenticationToken(
                dto.login(), dto.senha());
        var authentication = authenticationManager.authenticate(credentials);
        var token = tokenService.generateToken(authentication);
        return new DadosTokenJWT(token);
    }

}
