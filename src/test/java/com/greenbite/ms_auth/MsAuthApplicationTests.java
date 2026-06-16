package com.greenbite.ms_auth;

import com.greenbite.ms_auth.model.Usuario;
import com.greenbite.ms_auth.repository.UsuarioRepository;
import com.greenbite.ms_auth.service.AuthService;
import com.greenbite.ms_auth.security.JwtUtil;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;
import java.util.Optional;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class MsAuthApplicationTests {

    @Mock
    private UsuarioRepository usuarioRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private JwtUtil jwtUtil;

    @InjectMocks
    private AuthService authService;

    private Usuario usuario;

    @BeforeEach
    void setUp() {
        usuario = new Usuario();
        usuario.setId(1L);
        usuario.setNombre("Juan Verde");
        usuario.setEmail("juan@greenbite.cl");
        usuario.setPassword("hashedPassword");
        usuario.setRol(Usuario.Rol.CLIENTE);
        usuario.setActivo(true);
    }

    @Test
    void registrar_usuarioNuevo_exitoso() {
        when(usuarioRepository.existsByEmail("juan@greenbite.cl")).thenReturn(false);
        when(passwordEncoder.encode("1234")).thenReturn("hashedPassword");
        when(usuarioRepository.save(any(Usuario.class))).thenReturn(usuario);

        Usuario resultado = authService.registrar(
            "Juan Verde", "juan@greenbite.cl", "1234", Usuario.Rol.CLIENTE
        );

        assertNotNull(resultado);
        assertEquals("juan@greenbite.cl", resultado.getEmail());
        assertEquals(Usuario.Rol.CLIENTE, resultado.getRol());
        verify(usuarioRepository, times(1)).save(any(Usuario.class));
    }

    @Test
    void registrar_emailDuplicado_lanzaExcepcion() {
        when(usuarioRepository.existsByEmail("juan@greenbite.cl")).thenReturn(true);

        RuntimeException ex = assertThrows(RuntimeException.class, () ->
            authService.registrar("Juan Verde", "juan@greenbite.cl", "1234", Usuario.Rol.CLIENTE)
        );

        assertEquals("El email ya está registrado", ex.getMessage());
        verify(usuarioRepository, never()).save(any());
    }

    @Test
    void login_credencialesCorrectas_retornaToken() {
        when(usuarioRepository.findByEmail("juan@greenbite.cl")).thenReturn(Optional.of(usuario));
        when(passwordEncoder.matches("1234", "hashedPassword")).thenReturn(true);
        when(jwtUtil.generateToken("juan@greenbite.cl", "CLIENTE")).thenReturn("jwt-token-123");

        var resultado = authService.login("juan@greenbite.cl", "1234");

        assertNotNull(resultado);
        assertEquals("jwt-token-123", resultado.get("token"));
        assertEquals("CLIENTE", resultado.get("rol"));
        assertEquals("Juan Verde", resultado.get("nombre"));
    }

    @Test
    void login_usuarioNoExiste_lanzaExcepcion() {
        when(usuarioRepository.findByEmail("noexiste@greenbite.cl")).thenReturn(Optional.empty());

        RuntimeException ex = assertThrows(RuntimeException.class, () ->
            authService.login("noexiste@greenbite.cl", "1234")
        );

        assertEquals("Usuario no encontrado", ex.getMessage());
    }

    @Test
    void login_passwordIncorrecta_lanzaExcepcion() {
        when(usuarioRepository.findByEmail("juan@greenbite.cl")).thenReturn(Optional.of(usuario));
        when(passwordEncoder.matches("wrongpass", "hashedPassword")).thenReturn(false);

        RuntimeException ex = assertThrows(RuntimeException.class, () ->
            authService.login("juan@greenbite.cl", "wrongpass")
        );

        assertEquals("Contraseña incorrecta", ex.getMessage());
    }

    @Test
    void usuario_rolCliente_esValido() {
        assertEquals(Usuario.Rol.CLIENTE, usuario.getRol());
        assertTrue(usuario.isActivo());
    }
}