module ibex_aes32 (
  input  logic [31:0] rs1_i,
  input  logic [31:0] rs2_i,
  input  logic [1:0]  bs_i,
  input  logic [1:0]  aes_op_i,

  output logic [31:0] result_o
);

  // Internal signals
  logic [7:0] selected_byte;
  logic [7:0] sbox_result;
  logic [31:0] rotated_sbox;
  logic [31:0] mixed_sbox;

  // Select one byte from rs2
  always_comb begin
    unique case (bs_i)
      2'b00: selected_byte = rs2_i[7:0];
      2'b01: selected_byte = rs2_i[15:8];
      2'b10: selected_byte = rs2_i[23:16];
      2'b11: selected_byte = rs2_i[31:24];
      default: selected_byte = 8'h00;
    endcase
  end

  // Multiplication in the AES finite field GF(2^8)
  function automatic logic [7:0] gf_mul(
    input logic [7:0] a,
    input logic [7:0] b
  );
    logic [7:0] aa;
    logic [7:0] bb;
    logic [7:0] product;
    logic        carry;
    integer      i;

    begin
      aa      = a;
      bb      = b;
      product = 8'h00;

      for (i = 0; i < 8; i = i + 1) begin
        if (bb[0])
          product = product ^ aa;

        carry = aa[7];
        aa = aa << 1;

        if (carry)
          aa = aa ^ 8'h1B;

        bb = bb >> 1;
      end

      gf_mul = product;
    end
  endfunction

  // Partial forward AES MixColumns transformation
  function automatic logic [31:0] aes_mixcolumn_byte_fwd(
    input logic [7:0] so
  );
    begin
      aes_mixcolumn_byte_fwd = {
        gf_mul(so, 8'h03),
        so,
        so,
        gf_mul(so, 8'h02)
      };
    end
  endfunction

  // Partial inverse AES MixColumns transformation
  function automatic logic [31:0] aes_mixcolumn_byte_inv(
    input logic [7:0] so
  );
    begin
      aes_mixcolumn_byte_inv = {
        gf_mul(so, 8'h0B),
        gf_mul(so, 8'h0D),
        gf_mul(so, 8'h09),
        gf_mul(so, 8'h0E)
      };
    end
  endfunction

  // Multiplicative inverse in GF(2^8)
  // In AES, 0 has an inverse value of 0 by definition.
  function automatic logic [7:0] gf_inv(
    input logic [7:0] a
  );
    logic [7:0] a2;
    logic [7:0] a4;
    logic [7:0] a8;
    logic [7:0] a16;
    logic [7:0] a32;
    logic [7:0] a64;
    logic [7:0] a128;
    logic [7:0] result;

    begin
      a2   = gf_mul(a, a);
      a4   = gf_mul(a2, a2);
      a8   = gf_mul(a4, a4);
      a16  = gf_mul(a8, a8);
      a32  = gf_mul(a16, a16);
      a64  = gf_mul(a32, a32);
      a128 = gf_mul(a64, a64);

      // a^254 = a^(128+64+32+16+8+4+2)
      result = gf_mul(a128, a64);
      result = gf_mul(result, a32);
      result = gf_mul(result, a16);
      result = gf_mul(result, a8);
      result = gf_mul(result, a4);
      result = gf_mul(result, a2);

      gf_inv = (a == 8'h00) ? 8'h00 : result;
    end
  endfunction

  // Forward AES affine transformation
  function automatic logic [7:0] aes_affine(
    input logic [7:0] a
  );
    begin
      aes_affine = a ^
                   {a[6:0], a[7]} ^
                   {a[5:0], a[7:6]} ^
                   {a[4:0], a[7:5]} ^
                   {a[3:0], a[7:4]} ^
                   8'h63;
    end
  endfunction

  // Inverse AES affine transformation
  function automatic logic [7:0] aes_affine_inv(
    input logic [7:0] a
  );
    begin
      aes_affine_inv = {a[6:0], a[7]} ^
                       {a[4:0], a[7:5]} ^
                       {a[1:0], a[7:2]} ^
                       8'h05;
    end
  endfunction

  // Forward AES S-box
  function automatic logic [7:0] aes_sbox_fwd(
    input logic [7:0] a
  );
    begin
      aes_sbox_fwd = aes_affine(gf_inv(a));
    end
  endfunction

  // Inverse AES S-box
  function automatic logic [7:0] aes_sbox_inv(
    input logic [7:0] a
  );
    begin
      aes_sbox_inv = gf_inv(aes_affine_inv(a));
    end
  endfunction

  always_comb begin
    // Select forward or inverse AES S-box
    if (aes_op_i[1])
      sbox_result = aes_sbox_inv(selected_byte);
    else
      sbox_result = aes_sbox_fwd(selected_byte);

    // Select the appropriate MixColumns transformation
    case (aes_op_i)
      2'b01: mixed_sbox = aes_mixcolumn_byte_fwd(sbox_result);
      2'b11: mixed_sbox = aes_mixcolumn_byte_inv(sbox_result);
      default: mixed_sbox = {24'h000000, sbox_result};
    endcase

    // Rotate the selected contribution left by 8 * bs
    rotated_sbox = (mixed_sbox << (8 * bs_i)) |
                   (mixed_sbox >> (32 - (8 * bs_i)));

    // XOR with rs1
    result_o = rs1_i ^ rotated_sbox;
  end

endmodule
