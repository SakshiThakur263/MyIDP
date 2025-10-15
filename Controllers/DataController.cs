using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace MyIDP.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class DataController : ControllerBase
    {
        [Authorize(Roles = "user")]
        [HttpGet("user")]
        public IActionResult GetUserData() => Ok("User-specific data");

        [Authorize]
        [HttpGet("admin")]
        public IActionResult GetAdminData() => Ok("Admin-specific data");
    }
}
