using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Fbmcp.Accounts.Data.Migrations
{
    /// <inheritdoc />
    public partial class Invited : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "invited",
                table: "sign_up_requests",
                type: "boolean",
                nullable: false,
                defaultValue: false);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "invited",
                table: "sign_up_requests");
        }
    }
}
