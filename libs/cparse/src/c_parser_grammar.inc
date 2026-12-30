// CParser.java's productions, ported from the generated parser in its shape: each choice
// made by the next token (jj_la1 recorded as Java records it) or a trial scan (jj_2_N), and each
// action as the grammar's Java has it. Included inside the CParser class (c_parser.cc). The grammar
// comes from a C grammar for JavaCC that Doug South contributed in 1997: see NOTICE.
// clang-format off

  void TranslationUnit() {
    for (;;) {
      monitor_tick();
      ExternalDeclaration();
      if (!jj_2_1(1)) goto label_1;
    }
    label_1:;
    jj_consume_token(0);

  }

  void ExternalDeclaration() {
    if (jj_2_3(2147483647)) {
      FunctionDefinition();
      jj_consume_token(146);
      if (jj_2_2(1)) {
        StatementList();
      }
      jj_consume_token(147);
    } else if (jj_2_4(1)) {
      Declaration();
    } else {
      switch (ntk()) {
      case PRAGMA: case PRAGMA_FUNC:
        PragmaSpec();
        break;
      case STATICASSERT:
        StaticAssert();
        break;
      case LINE: case LINEALT:
        LineDef();
        break;
      case 148:
        jj_consume_token(148);
        break;
      default:
        jj_la1[0] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
    }
        // (no monitor to cancel it)
        typedefParsingStack.clear();
  }

  void LineDef() {
    TokenRef lineTok, fileTok;
    switch (ntk()) {
    case LINE:
      jj_consume_token(LINE);
      break;
    case LINEALT:
      jj_consume_token(LINEALT);
      break;
    default:
      jj_la1[1] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
    lineTok = jj_consume_token(LINENUMBER_LITERAL);
    fileTok = jj_consume_token(PATH_LITERAL);
    switch (ntk()) {
    case INTEGER_LITERAL:
      for (;;) {
        jj_consume_token(INTEGER_LITERAL);
        switch (ntk()) {
        case INTEGER_LITERAL:
          break;
        default:
          jj_la1[2] = jj_gen;
          goto label_2;
        }
      }
      label_2:;
      break;
    default:
      jj_la1[3] = jj_gen;
    }
        if (fileTok->image.size() < 2) throw_java(u"java.lang.StringIndexOutOfBoundsException", std::nullopt);
        headerFileName= fileTok->image.substr(1, fileTok->image.size() - 2);
        {
          const auto line = parse_int(lineTok->image);
          if (!line) throw_java(u"java.lang.NumberFormatException", u"For input string: \"" + lineTok->image + u"\"");
          headerFileLine= *line;
        }
        headerFileLineOffset= lineTok->beginLine;
        currentCategoryName = getFileName(*headerFileName);
  }

  JType ObjcDef() {
    TokenRef nameTok;
    nameTok = jj_consume_token(OBJC_IDENTIFIER);
    for (;;) {
      switch (ntk()) {
      case OBJC_IGNORE: case OBJC_IDENTIFIER: case OBJC2_IGNORE:
        break;
      default:
        jj_la1[4] = jj_gen;
        goto label_3;
      }
      switch (ntk()) {
      case OBJC_IDENTIFIER:
        jj_consume_token(OBJC_IDENTIFIER);
        break;
      case OBJC_IGNORE:
        jj_consume_token(OBJC_IGNORE);
        break;
      case OBJC2_IGNORE:
        jj_consume_token(OBJC2_IGNORE);
        break;
      default:
        jj_la1[5] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
    }
    label_3:;
    switch (ntk()) {
    case OBJC_SEMI:
      jj_consume_token(OBJC_SEMI);
      break;
    case OBJC2_END:
      jj_consume_token(OBJC2_END);
      break;
    default:
      jj_la1[6] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
        return addTypedef(nameTok->image, resolveInternal("VoidDataType"));
    std::unreachable();
  }

  void FunctionDefinition() {
    DeclRef retDT = decl();
    DeclRef dec = nullptr;
    if (jj_2_5(2147483647)) {
      retDT = DeclarationSpecifiers(retDT);
    }
     typedefParsingStack.push_back(false);
    dec = Declarator(retDT, nullptr);
    if (jj_2_6(1)) {
      DeclarationList();
    }
                                                        popTypedef();
        if (isFunctionDefinition(dec->getDataType())) {
            addDef(functions, dec->getName(), dec->getDataType());
        }
  }

  DeclRef Declaration() {
    DeclRef dec = decl();
    JType dt = nullptr;
    if (jj_2_7(1)) {
      dec = DeclarationSpecifiers(dec);
      switch (ntk()) {
      case VOLATILE: case STATIC: case CONST: case DECLSPEC: case PRAGMA: case PRAGMA_FUNC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case IDENTIFIER: case 149: case 151: case 157: case 158:
        InitDeclaratorList(dec);
        break;
      default:
        jj_la1[7] = jj_gen;
      }
      jj_consume_token(148);
    } else {
      switch (ntk()) {
      case PROTOCOL: case INTERFACE:
        switch (ntk()) {
        case PROTOCOL:
          jj_consume_token(PROTOCOL);
          break;
        case INTERFACE:
          jj_consume_token(INTERFACE);
          break;
        default:
          jj_la1[8] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
        }
        dt = ObjcDef();
            setDataType(dec, dt);
        break;
      default:
        jj_la1[9] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
    }
        return dec;
    std::unreachable();
  }

  void DeclarationList() {
    for (;;) {
      Declaration();
      if (!jj_2_8(2147483647)) goto label_4;
    }
    label_4:;
  }

  DeclRef DeclarationSpecifiers(DeclRef specDT) {
    DeclRef typeDT= nullptr;
    switch (ntk()) {
    case REGISTER: case TYPEDEF: case EXTERN: case STATIC: case THREADLOCAL: case CONST: case AUTO:
      specDT = StorageClassSpecifier(specDT);
      if (jj_2_9(1)) {
        //            LOOKAHEAD(DeclarationSpecifiers(specDT))
                    specDT = DeclarationSpecifiers(specDT);
      }
      break;
    case UNSIGNED: case DOUBLE: case SIGNED: case FLOAT: case SHORT: case LONG: case INT8: case INT16: case INT32: case INT64: case BOOL: case VOID: case CHAR: case INT:
      specDT = BuiltInDeclarationSpecifier(specDT);
      if (jj_2_10(2147483647)) {
        specDT = TypeQualifierList(specDT);
      }
      break;
    default:
      jj_la1[10] = jj_gen;
      if (jj_2_13(1)) {
        specDT = TypeSpecifier(specDT);
        if (jj_2_11(2147483647) && (specDT->getDataType() == nullptr)) {
          //            LOOKAHEAD(DeclarationSpecifiers()
          //                     , { (typeDT == nullptr ||
          //                         (!typeDT->getName().equals(getToken(1)->image) && !isType(getToken(1)->image))) }
           //                     )
                      specDT = DeclarationSpecifiers(specDT);
        }
      } else {
        switch (ntk()) {
        case VOLATILE: case STATIC: case CONST: case DECLSPEC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case 151:
          specDT = TypeQualifier(specDT);
          if (jj_2_12(2147483647)) {
            specDT = DeclarationSpecifiers(specDT);
          }
          break;
        default:
          jj_la1[11] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
        }
      }
    }
    if (jj_2_14(2147483647)) {
      specDT = TypeQualifier(specDT);
    }
        if (specDT == nullptr) {
            specDT = decl(typeDT);
        }
        return specDT;
    std::unreachable();
  }

  DeclRef StorageClassSpecifier(DeclRef specDT) {
    switch (ntk()) {
    case AUTO:
      jj_consume_token(AUTO);
      break;
    case REGISTER:
      jj_consume_token(REGISTER);
      break;
    case STATIC:
      jj_consume_token(STATIC);
      break;
    case CONST:
      jj_consume_token(CONST);
      break;
    case THREADLOCAL:
      jj_consume_token(THREADLOCAL);
      break;
    case EXTERN:
      jj_consume_token(EXTERN);
      switch (ntk()) {
      case STRING_LITERAL:
        MultiLineString();
        break;
      default:
        jj_la1[12] = jj_gen;
      }
      break;
    case TYPEDEF:
      jj_consume_token(TYPEDEF);
            //            System.out.println("TYPEDEF! " + typedefParsingStack.size());
            typedefParsingStack.push_back(true);
      break;
    default:
      jj_la1[13] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
        return specDT;
    std::unreachable();
  }

  DeclRef BuiltInTypeSpecifier(DeclRef dec) {
    JType dt;
    switch (ntk()) {
    case VOID:
      jj_consume_token(VOID);
                                 setDataType(dec, resolveInternal("VoidDataType"));
      break;
    case CHAR:
      jj_consume_token(CHAR);
                                   dt = dec->getDataType();
                                if (dt != nullptr) {
                                    if (dt == resolveInternal("UnsignedIntegerDataType")) {
                                         dt = resolveInternal("UnsignedCharDataType");
                                    } else if (dt == resolveInternal("IntegerDataType")) {
                                         dt = resolveInternal("CharDataType");
                                    } else {
                                         throw ParseException(u"Bad datatype " + displayName(dt) + u" char");
                                    }
                                }
                                else {
                                    dt = resolveInternal("CharDataType");
                                }
                                setDataType(dec, dt);
      break;
    case SHORT:
      jj_consume_token(SHORT);
                              dt = dec->getDataType();
                           if (dt == nullptr) {
                               dt = resolveInternal("ShortDataType");
                           } else if (dt == resolveInternal("UnsignedIntegerDataType")) {
                               dt = resolveInternal("UnsignedShortDataType");
                           } else if (dt == resolveInternal("IntegerDataType")) {
                               dt = resolveInternal("ShortDataType");
                           } else {
                              throw ParseException(u"Bad datatype " + displayName(dt) + u" short");
                           }
                           setDataType(dec, dt);
      if (jj_2_15(2147483647)) {
        dec = BuiltInDeclarationSpecifier(dec);
      }
      break;
    case INT:
      jj_consume_token(INT);
                                dt = dec->getDataType();
                               if (dt == nullptr ) {
                                 setDataType(dec, resolveInternal("IntegerDataType"));
                               }
      break;
    case LONG:
      jj_consume_token(LONG);
                                 dt = dec->getDataType();
                              if ( dt == nullptr) {
                                  dt = resolveInternal("LongDataType");
                              } else if ( dt == resolveInternal("UnsignedIntegerDataType")) {
                                  dt = resolveInternal("UnsignedLongDataType");
                              } else if (dt == resolveInternal("IntegerDataType")) {
                                 dt = resolveInternal("LongDataType");
                              } else if (dt == resolveInternal("LongDataType")) {
                                 dt = resolveInternal("LongLongDataType");
                              } else if (dt == resolveInternal("UnsignedLongDataType")) {
                                 dt = resolveInternal("UnsignedLongLongDataType");
                              } else {
                                 throw ParseException(u"Bad datatype " + displayName(dt) + u" long");
                              }
                               setDataType(dec, dt);
      if (jj_2_16(2147483647)) {
        dec = BuiltInDeclarationSpecifier(dec);
      }
      break;
    case FLOAT:
      jj_consume_token(FLOAT);
                              dt = dec->getDataType();
                          if ( dt == nullptr) {
                              dt = resolveInternal("FloatDataType");
                          } else if ( dt == resolveInternal("LongDataType")) {
                              dt = resolveInternal("DoubleDataType");
                           } else {
                              throw ParseException(u"Bad datatype " + displayName(dt) + u" long");
                          }
                          setDataType(dec, dt);
      break;
    case DOUBLE:
      jj_consume_token(DOUBLE);
                               setDataType(dec, resolveInternal("DoubleDataType"));
      break;
    case SIGNED:
      jj_consume_token(SIGNED);
                              dt = dec->getDataType();
                          if ( dt == nullptr) {
                              dt = resolveInternal("IntegerDataType");
                          } else {
                              // data type already set, don't do anything?
                             dt = dt;
                          }
                          setDataType(dec, dt);
      if (jj_2_17(2147483647)) {
        dec = BuiltInDeclarationSpecifier(dec);
      }
      break;
    case UNSIGNED:
      jj_consume_token(UNSIGNED);
                                dt = dec->getDataType();
                              if ( dt == nullptr) {
                                  dt = resolveInternal("UnsignedIntegerDataType");
                              } else if (dt == resolveInternal("ShortDataType")) {
                                 dt = resolveInternal("UnsignedShortDataType");
                              } else if (dt == resolveInternal("LongDataType")) {
                                 dt = resolveInternal("UnsignedLongDataType");
                              } else if (dt == resolveInternal("LongLongDataType")) {
                                 dt = resolveInternal("UnsignedLongLongDataType");
                              } else {
                                 throw ParseException(u"Bad datatype " + displayName(dt) + u" unsigned");
                              }
                              setDataType(dec, dt);
      if (jj_2_18(2147483647)) {
        dec = BuiltInDeclarationSpecifier(dec);
      }
      break;
    case INT8:
      jj_consume_token(INT8);
                              setDataType(dec, resolveInternal("SignedByteDataType"));
      break;
    case INT16:
      jj_consume_token(INT16);
                              setDataType(dec, resolveInternal("ShortDataType"));
      break;
    case INT32:
      jj_consume_token(INT32);
                              setDataType(dec, resolveInternal("IntegerDataType"));
      break;
    case INT64:
      jj_consume_token(INT64);
                              setDataType(dec, resolveInternal("LongLongDataType"));
      break;
    case BOOL:
      jj_consume_token(BOOL);
                              setDataType(dec, resolveInternal("BooleanDataType"));
      break;
    default:
      jj_la1[14] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
        return dec;
    std::unreachable();
  }

  DeclRef BuiltInDeclarationSpecifier(DeclRef dec) {
    JType dt= nullptr;
    dec = BuiltInTypeSpecifier(dec);
        return dec;
    std::unreachable();
  }

  DeclRef TypeSpecifier(DeclRef dec) {
                                               JType dt = nullptr;
    switch (ntk()) {
    case STRUCT: case UNION:
      dt = StructOrUnionSpecifier();
      break;
    case ENUM:
      dt = EnumSpecifier();
      break;
    default:
      jj_la1[15] = jj_gen;
      if (isType(getToken(1)->image)) {
        dt = TypedefName();
      } else {
        jj_consume_token(-1);
        throw ParseException();
      }
    }
        setDataType(dec, dt);
        return dec;
    std::unreachable();
  }

  DeclRef TypeQualifier(DeclRef dec) {
    switch (ntk()) {
    case CONST:
      jj_consume_token(CONST);
                 dec->addQualifier(CONST);
      break;
    case VOLATILE:
      jj_consume_token(VOLATILE);
      break;
    case CDECL:
      jj_consume_token(CDECL);
                dec->addQualifier(CDECL);
      break;
    case NEAR:
      jj_consume_token(NEAR);
      break;
    case FAR:
      jj_consume_token(FAR);
      break;
    case STDCALL:
      jj_consume_token(STDCALL);
                  dec->addQualifier(STDCALL);
      break;
    case FASTCALL:
      jj_consume_token(FASTCALL);
                   dec->addQualifier(FASTCALL);
      break;
    case VECTORCALL:
      jj_consume_token(VECTORCALL);
                     dec->addQualifier(VECTORCALL);
      break;
    case RUSTCALL:
      jj_consume_token(RUSTCALL);
                   dec->addQualifier(RUSTCALL);
      break;
    case PASCALCALL:
      jj_consume_token(PASCALCALL);
                     dec->addQualifier(PASCALCALL);
      break;
    case NORETURN:
      jj_consume_token(NORETURN);
                   dec->addQualifier(NORETURN);
      break;
    case W64:
      jj_consume_token(W64);
      break;
    case PTR64:
      jj_consume_token(PTR64);
      break;
    case PTR32:
      jj_consume_token(PTR32);
      break;
    case INLINE:
      jj_consume_token(INLINE);
      break;
    case RESTRICT:
      jj_consume_token(RESTRICT);
      break;
    case EXTENSION:
      jj_consume_token(EXTENSION);
      break;
    case STATIC:
      jj_consume_token(STATIC);
      break;
    case PACKED:
      jj_consume_token(PACKED);
                 dec->addQualifier(PACKED);
      break;
    case UNALIGNED:
      jj_consume_token(UNALIGNED);
      break;
    case DECLSPEC: case READABLETO: case ALIGNAS: case ATTRIBUTE: case ASM: case 151:
      DeclSpec(dec);
      break;
    default:
      jj_la1[16] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
        return dec;
    std::unreachable();
  }

  void AttributeSpec(DeclRef dec) {
    switch (ntk()) {
    case ATTRIBUTE:
      jj_consume_token(ATTRIBUTE);
      jj_consume_token(149);
      SubIdent(dec);
      jj_consume_token(150);
      break;
    case ASM:
      AsmStatement();
      break;
    case 151:
      jj_consume_token(151);
      jj_consume_token(151);
      AttributeList(dec);
      jj_consume_token(152);
      jj_consume_token(152);
      break;
    case ALIGNAS:
      AlignmentSpecifier();
      break;
    default:
      jj_la1[17] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
  }

  void AlignmentSpecifier() {
                              DeclRef dt = decl();
    jj_consume_token(ALIGNAS);
    jj_consume_token(149);
    switch (ntk()) {
    case VOLATILE: case STATIC: case CONST: case DECLSPEC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case 151:
      TypeQualifier(dt);
      break;
    case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case SIZEOF: case ALIGNOF: case IDENTIFIER: case 149: case 157: case 158: case 161: case 162: case 188: case 189: case 190: case 191:
      AssignmentExpression();
      break;
    default:
      jj_la1[18] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
    jj_consume_token(150);
  }

  void AttributeList(DeclRef dec) {
    AttributeToken(dec);
    switch (ntk()) {
    case 153:
      for (;;) {
        jj_consume_token(153);
        AttributeToken(dec);
        switch (ntk()) {
        case 153:
          break;
        default:
          jj_la1[19] = jj_gen;
          goto label_5;
        }
      }
      label_5:;
      break;
    default:
      jj_la1[20] = jj_gen;
    }
  }

  void AttributeToken(DeclRef dec) {
    switch (ntk()) {
    case IDENTIFIER:
      jj_consume_token(IDENTIFIER);
      break;
    case VOLATILE: case STATIC: case CONST: case DECLSPEC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case 151:
      TypeQualifier(dec);
      break;
    default:
      jj_la1[21] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
    switch (ntk()) {
    case 154:
      jj_consume_token(154);
      jj_consume_token(154);
      switch (ntk()) {
      case IDENTIFIER:
        jj_consume_token(IDENTIFIER);
        break;
      case VOLATILE: case STATIC: case CONST: case DECLSPEC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case 151:
        TypeQualifier(dec);
        break;
      default:
        jj_la1[22] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
      break;
    default:
      jj_la1[23] = jj_gen;
    }
    switch (ntk()) {
    case 149:
      jj_consume_token(149);
      switch (ntk()) {
      case IDENTIFIER:
        jj_consume_token(IDENTIFIER);
        break;
      case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL:
        Constant();
        break;
      default:
        jj_la1[24] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
      switch (ntk()) {
      case 153:
        for (;;) {
          jj_consume_token(153);
          switch (ntk()) {
          case IDENTIFIER:
            jj_consume_token(IDENTIFIER);
            break;
          case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL:
            Constant();
            break;
          default:
            jj_la1[25] = jj_gen;
            jj_consume_token(-1);
            throw ParseException();
          }
          switch (ntk()) {
          case 153:
            break;
          default:
            jj_la1[26] = jj_gen;
            goto label_6;
          }
        }
        label_6:;
        break;
      default:
        jj_la1[27] = jj_gen;
      }
      jj_consume_token(150);
      break;
    default:
      jj_la1[28] = jj_gen;
    }
  }

  void AttributeSpecList(DeclRef dec) {
    for (;;) {
      AttributeSpec(dec);
      switch (ntk()) {
      case ALIGNAS: case ATTRIBUTE: case ASM: case 151:
        break;
      default:
        jj_la1[29] = jj_gen;
        goto label_7;
      }
    }
    label_7:;
  }

  void SubIdent(DeclRef dec) {
   TokenRef id = nullptr;
   DeclRef dt = decl();
    switch (ntk()) {
    case 149:
      jj_consume_token(149);
      switch (ntk()) {
      case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case VOLATILE: case STATIC: case CONST: case DECLSPEC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case IDENTIFIER: case 149: case 151:
        SubIdent(dec);
        break;
      default:
        jj_la1[30] = jj_gen;
      }
      jj_consume_token(150);
      break;
    case VOLATILE: case STATIC: case CONST: case DECLSPEC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case IDENTIFIER: case 151:
      switch (ntk()) {
      case IDENTIFIER:
        id = jj_consume_token(IDENTIFIER);
        break;
      case VOLATILE: case STATIC: case CONST: case DECLSPEC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case 151:
        TypeQualifier(dec);
        break;
      default:
        jj_la1[31] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
      switch (ntk()) {
      case 149: case 155:
        switch (ntk()) {
        case 149:
          jj_consume_token(149);
          switch (ntk()) {
          case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case VOLATILE: case STATIC: case CONST: case DECLSPEC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case IDENTIFIER: case 149: case 151:
            SubIdent(dt);
            break;
          default:
            jj_la1[32] = jj_gen;
          }
          jj_consume_token(150);
          break;
        case 155:
          jj_consume_token(155);
          SubIdent(dt);
          break;
        default:
          jj_la1[33] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
        }
        break;
      default:
        jj_la1[34] = jj_gen;
      }
      switch (ntk()) {
      case 153:
        jj_consume_token(153);
        SubIdent(dt);
        break;
      default:
        jj_la1[35] = jj_gen;
      }
      break;
    case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL:
      Constant();
      switch (ntk()) {
      case 153:
        jj_consume_token(153);
        SubIdent(dt);
        break;
      default:
        jj_la1[36] = jj_gen;
      }
      break;
    default:
      jj_la1[37] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
        if (id != nullptr && jlang::replace(id->image, u"_", u"") == u"noreturn") {
            dec->addQualifier(NORETURN);
            if (isFunctionDefinition(dec->getDataType())) {
               applyFunctionQualifiers(dec, dec->getDataType());
            }
        }
  }

  void DeclSpec(DeclRef dec) {
    switch (ntk()) {
    case DECLSPEC: case READABLETO:
      switch (ntk()) {
      case DECLSPEC:
        jj_consume_token(DECLSPEC);
        break;
      case READABLETO:
        jj_consume_token(READABLETO);
        break;
      default:
        jj_la1[38] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
      jj_consume_token(149);
      DeclSpecifier(dec);
      jj_consume_token(150);
      break;
    case ALIGNAS: case ATTRIBUTE: case ASM: case 151:
      AttributeSpecList(dec);
      break;
    default:
      jj_la1[39] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
  }

  void DeclSpecifier(DeclRef dec) {
   TokenRef id = nullptr;
    switch (ntk()) {
    case 149:
      jj_consume_token(149);
      DeclSpecifier(dec);
      jj_consume_token(150);
      break;
    case IDENTIFIER:
      for (;;) {
        id = jj_consume_token(IDENTIFIER);
                         if (id != nullptr && id->image == u"noreturn") dec->addQualifier(NORETURN);
        switch (ntk()) {
        case IDENTIFIER:
          break;
        default:
          jj_la1[40] = jj_gen;
          goto label_8;
        }
      }
      label_8:;
      switch (ntk()) {
      case 149:
        jj_consume_token(149);
        DeclConstant();
        for (;;) {
          switch (ntk()) {
          case INTEGER_LITERAL: case STRING_LITERAL: case IDENTIFIER: case 149: case 154: case 156:
            break;
          default:
            jj_la1[41] = jj_gen;
            goto label_9;
          }
          DeclConstant();
        }
        label_9:;
        jj_consume_token(150);
        break;
      default:
        jj_la1[42] = jj_gen;
      }
      break;
    default:
      jj_la1[43] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
  }

  void DeclConstant() {
    switch (ntk()) {
    case INTEGER_LITERAL:
      jj_consume_token(INTEGER_LITERAL);
      break;
    case IDENTIFIER:
      jj_consume_token(IDENTIFIER);
      switch (ntk()) {
      case 154:
        jj_consume_token(154);
        jj_consume_token(INTEGER_LITERAL);
        break;
      default:
        jj_la1[44] = jj_gen;
      }
      break;
    case STRING_LITERAL: case 149: case 154: case 156:
      switch (ntk()) {
      case 156:
        jj_consume_token(156);
        break;
      case 154:
        jj_consume_token(154);
        break;
      case IDENTIFIER:
        jj_consume_token(IDENTIFIER);
        break;
      case 149:
        jj_consume_token(149);
        jj_consume_token(150);
        break;
      case STRING_LITERAL:
        MultiLineString();
        break;
      default:
        jj_la1[45] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
      break;
    default:
      jj_la1[46] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
  }

  TokenRef MultiLineString() {
   TokenRef t = nullptr;
   TokenRef r = nullptr;
    for (;;) {
      t = jj_consume_token(STRING_LITERAL);
        if (r == nullptr) {
           r = t;
        } else {
          if (t->image.empty()) throw_java(u"java.lang.StringIndexOutOfBoundsException", std::nullopt);
          r->image = r->image + t->image.substr(1);
        }
      switch (ntk()) {
      case STRING_LITERAL:
        break;
      default:
        jj_la1[47] = jj_gen;
        goto label_10;
      }
    }
    label_10:;
      return r;
    std::unreachable();
  }

  void PragmaSpec() {
    switch (ntk()) {
    case PRAGMA:
      jj_consume_token(PRAGMA);
      for (;;) {
        PragmaSpecifier();
        switch (ntk()) {
        case PIDENTIFIER: case POPEN:
          break;
        default:
          jj_la1[48] = jj_gen;
          goto label_11;
        }
      }
      label_11:;
      break;
    case PRAGMA_FUNC:
      jj_consume_token(PRAGMA_FUNC);
      PragmaSpecifier();
      break;
    default:
      jj_la1[49] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
  }

  void PragmaSpecifier() {
   TokenRef id;
   TokenRef ds1=nullptr, ds2=nullptr, ds3 = nullptr;
    if (jj_2_19(3)) {
      jj_consume_token(POPEN);
      PragmaSpecifier();
      jj_consume_token(PCLOSE);
    } else {
      switch (ntk()) {
      case PIDENTIFIER:
        id = jj_consume_token(PIDENTIFIER);
        for (;;) {
          switch (ntk()) {
          case PIDENTIFIER: case PCOMMA: case PINTEGER_LITERAL: case PSTRING_LITERAL:
            break;
          default:
            jj_la1[50] = jj_gen;
            goto label_12;
          }
          switch (ntk()) {
          case PIDENTIFIER:
            jj_consume_token(PIDENTIFIER);
            break;
          case PINTEGER_LITERAL:
            jj_consume_token(PINTEGER_LITERAL);
            break;
          case PSTRING_LITERAL:
            jj_consume_token(PSTRING_LITERAL);
            break;
          case PCOMMA:
            jj_consume_token(PCOMMA);
            break;
          default:
            jj_la1[51] = jj_gen;
            jj_consume_token(-1);
            throw ParseException();
          }
        }
        label_12:;
        switch (ntk()) {
        case POPEN:
          jj_consume_token(POPEN);
          switch (ntk()) {
          case PIDENTIFIER: case POPEN: case PMINUS: case PPLUS: case PSTAR: case PINTEGER_LITERAL: case PSTRING_LITERAL:
            for (;;) {
              ds1 = PragmaConstant();
              switch (ntk()) {
              case PIDENTIFIER: case POPEN: case PMINUS: case PPLUS: case PSTAR: case PINTEGER_LITERAL: case PSTRING_LITERAL:
                break;
              default:
                jj_la1[52] = jj_gen;
                goto label_13;
              }
            }
            label_13:;
            switch (ntk()) {
            case PCOMMA:
              jj_consume_token(PCOMMA);
              ds2 = PragmaConstant();
              switch (ntk()) {
              case PCOMMA:
                jj_consume_token(PCOMMA);
                ds3 = PragmaConstant();
                switch (ntk()) {
                case PCOMMA:
                  for (;;) {
                    jj_consume_token(PCOMMA);
                    PragmaConstant();
                    switch (ntk()) {
                    case PCOMMA:
                      break;
                    default:
                      jj_la1[53] = jj_gen;
                      goto label_14;
                    }
                  }
                  label_14:;
                  break;
                default:
                  jj_la1[54] = jj_gen;
                }
                break;
              default:
                jj_la1[55] = jj_gen;
              }
              break;
            default:
              jj_la1[56] = jj_gen;
            }
            break;
          default:
            jj_la1[57] = jj_gen;
          }
          jj_consume_token(PCLOSE);
          break;
        default:
          jj_la1[58] = jj_gen;
        }
    if (id->image == u"pack" && ds1 != nullptr) {
        TokenRef newPackVal = ds1;
        TokenRef ID = ds2;
        if (ds1->image == u"pop") {
            // pop and set current value
            packSize = popPack(ID);
            newPackVal = nullptr;
        }
        else if (ds1->image == u"push" && ds2 != nullptr) {
            if (parse_int(ds2->image)) {
                // second arg is an integer: the ID is default
                newPackVal = ds2;
                ID = nullptr;
            } else {
                // it is not, then second arg is an ID
                // and third arg is potentially a pack value
                newPackVal = ds3;
                ID = ds2;
            }
            pushPack(ID, packSize);
        }
        // set current pack value
        if (newPackVal != nullptr) {
            // second arg may be an integer; a bad one keeps the current pack size
            packSize = parse_int(newPackVal->image).value_or(packSize);
        }
    } else if (id->image == u"pack") {
       packSize = 0;
    }
        break;
      default:
        jj_la1[59] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
    }
  }

  TokenRef PragmaConstant() {
  TokenRef val = nullptr;
    switch (ntk()) {
    case PINTEGER_LITERAL:
      val = jj_consume_token(PINTEGER_LITERAL);
      break;
    case PMINUS: case PPLUS: case PSTAR:
      switch (ntk()) {
      case PSTAR:
        jj_consume_token(PSTAR);
        break;
      case PPLUS:
        jj_consume_token(PPLUS);
        break;
      case PMINUS:
        jj_consume_token(PMINUS);
        break;
      default:
        jj_la1[60] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
      for (;;) {
        switch (ntk()) {
        case PIDENTIFIER: case POPEN: case PMINUS: case PPLUS: case PSTAR: case PINTEGER_LITERAL: case PSTRING_LITERAL:
          break;
        default:
          jj_la1[61] = jj_gen;
          goto label_15;
        }
        PragmaConstant();
      }
      label_15:;
      break;
    case POPEN:
      for (;;) {
        jj_consume_token(POPEN);
        for (;;) {
          switch (ntk()) {
          case PIDENTIFIER: case POPEN: case PMINUS: case PPLUS: case PSTAR: case PINTEGER_LITERAL: case PSTRING_LITERAL:
            break;
          default:
            jj_la1[62] = jj_gen;
            goto label_17;
          }
          PragmaConstant();
        }
        label_17:;
        jj_consume_token(PCLOSE);
        switch (ntk()) {
        case POPEN:
          break;
        default:
          jj_la1[63] = jj_gen;
          goto label_16;
        }
      }
      label_16:;
      break;
    case PIDENTIFIER:
      val = jj_consume_token(PIDENTIFIER);
      switch (ntk()) {
      case PCOLON: case PSTRING_LITERAL:
        switch (ntk()) {
        case PSTRING_LITERAL:
          jj_consume_token(PSTRING_LITERAL);
          break;
        case PCOLON:
          jj_consume_token(PCOLON);
          for (;;) {
            switch (ntk()) {
            case PINTEGER_LITERAL:
              jj_consume_token(PINTEGER_LITERAL);
              break;
            case PIDENTIFIER:
              jj_consume_token(PIDENTIFIER);
              break;
            default:
              jj_la1[64] = jj_gen;
              jj_consume_token(-1);
              throw ParseException();
            }
            switch (ntk()) {
            case PIDENTIFIER: case PINTEGER_LITERAL:
              break;
            default:
              jj_la1[65] = jj_gen;
              goto label_18;
            }
          }
          label_18:;
          break;
        default:
          jj_la1[66] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
        }
        break;
      default:
        jj_la1[67] = jj_gen;
      }
      break;
    case PSTRING_LITERAL:
      val = jj_consume_token(PSTRING_LITERAL);
      for (;;) {
        switch (ntk()) {
        case PIDENTIFIER:
          break;
        default:
          jj_la1[68] = jj_gen;
          goto label_19;
        }
        jj_consume_token(PIDENTIFIER);
        switch (ntk()) {
        case POPEN:
          jj_consume_token(POPEN);
          jj_consume_token(PCLOSE);
          break;
        default:
          jj_la1[69] = jj_gen;
        }
        jj_consume_token(PSTRING_LITERAL);
      }
      label_19:;
      break;
    default:
      jj_la1[70] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
      return val;
    std::unreachable();
  }

  void StaticAssert() {
  Value expr = nullptr;
  TokenRef t, message=nullptr;
    t = jj_consume_token(STATICASSERT);
    jj_consume_token(149);
    expr = ConstantExpression();
    switch (ntk()) {
    case 153:
      jj_consume_token(153);
      for (;;) {
        switch (ntk()) {
        case STRING_LITERAL:
          message = jj_consume_token(STRING_LITERAL);
          break;
        case 156:
          jj_consume_token(156);
          jj_consume_token(IDENTIFIER);
          break;
        default:
          jj_la1[71] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
        }
        switch (ntk()) {
        case STRING_LITERAL: case 156:
          break;
        default:
          jj_la1[72] = jj_gen;
          goto label_20;
        }
      }
      label_20:;
      break;
    default:
      jj_la1[73] = jj_gen;
    }
    jj_consume_token(150);
        if (!expr.isNull()) {
          int evalue = getConstantValue(expr,1);
          if (evalue == 0) {
            jstring smessage = (message == nullptr ? jstring() : message->image);
              addNearParseMessage(u"Warning: Static_Assert possibly failed " + jstring(u" \"") + smessage + u"\"");
          }
        }
  }

  JType StructOrUnionSpecifier() {
    TokenRef t;
    TokenRef parent;
    TokenRef sname;
    JType comp;
    DeclRef dec = decl();
        typedefParsingStack.push_back(false);
        t= sname= nullptr;
        parent = nullptr;
    comp = StructOrUnion();
    if (jj_2_21(3)) {
      switch (ntk()) {
      case IDENTIFIER:
        t = jj_consume_token(IDENTIFIER);
        switch (ntk()) {
        case 154:
          jj_consume_token(154);
          parent = jj_consume_token(IDENTIFIER);
          break;
        default:
          jj_la1[74] = jj_gen;
        }
                comp=defineNamedComposite(t, nullptr, comp);
        break;
      default:
        jj_la1[75] = jj_gen;
      }
      jj_consume_token(146);
      if (jj_2_20(1)) {
        StructDeclarationList(comp);
      }
      jj_consume_token(147);
      switch (ntk()) {
      case ALIGNAS: case ATTRIBUTE: case ASM: case 151:
        AttributeSpecList(dec);
        break;
      default:
        jj_la1[76] = jj_gen;
      }
    } else {
      switch (ntk()) {
      case IDENTIFIER:
        sname = jj_consume_token(IDENTIFIER);
        break;
      default:
        jj_la1[77] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
    }
        if (t != nullptr) {
            comp = defineNamedComposite(t, parent, comp);
        } else if (sname != nullptr) {
            comp = defineForwardDeclaredComposite(sname, comp);
        }
        popTypedef();
        return comp;
    std::unreachable();
  }

  JType StructOrUnion() {
    JType comp;
    DeclRef dec = decl();
    switch (ntk()) {
    case STRUCT:
      jj_consume_token(STRUCT);
      for (;;) {
        switch (ntk()) {
        case DECLSPEC: case PRAGMA: case PRAGMA_FUNC: case READABLETO: case ALIGNAS: case ATTRIBUTE: case ASM: case 151:
          break;
        default:
          jj_la1[78] = jj_gen;
          goto label_21;
        }
        switch (ntk()) {
        case DECLSPEC: case READABLETO: case ALIGNAS: case ATTRIBUTE: case ASM: case 151:
          DeclSpec(dec);
          break;
        case PRAGMA: case PRAGMA_FUNC:
          PragmaSpec();
          break;
        default:
          jj_la1[79] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
        }
      }
      label_21:;
            comp = mk_.structure(getCurrentCategoryPath(), U8(ANONYMOUS_STRUCT_PREFIX + jdec(post_increment(cnt))), 0);

            // Always set the packing, because by default structures should be aligned
            if (packSize > 0) {
                must(mk_.set_explicit_packing(*comp, packSize));
            }
            else {
                mk_.set_packing_enabled(*comp, true); // ensure default packing enabled
            }
      break;
    case UNION:
      jj_consume_token(UNION);
      for (;;) {
        switch (ntk()) {
        case DECLSPEC: case READABLETO: case ALIGNAS: case ATTRIBUTE: case ASM: case 151:
          break;
        default:
          jj_la1[80] = jj_gen;
          goto label_22;
        }
        DeclSpec(dec);
      }
      label_22:;
            comp = mk_.union_type(getCurrentCategoryPath(), U8(ANONYMOUS_UNION_PREFIX + jdec(post_increment(cnt))));

            // Always set the packing, because by default structures should be aligned
            if (packSize > 0) {
                must(mk_.set_explicit_packing(*comp, packSize));
            } else {
                mk_.set_packing_enabled(*comp, true); // ensure default packing enabled
            }
      break;
    default:
      jj_la1[81] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
        return comp;
    std::unreachable();
  }

  void StructDeclarationList(JType comp) {
    for (;;) {
      StructDeclaration(comp);
      if (!jj_2_22(1)) goto label_23;
    }
    label_23:;
  }

  void InitDeclaratorList(DeclRef dt) {
    DeclRef initialDT = decl(dt);
    InitDeclarator(dt);
    for (;;) {
      switch (ntk()) {
      case 153:
        break;
      default:
        jj_la1[82] = jj_gen;
        goto label_24;
      }
      jj_consume_token(153);
            dt = decl(initialDT);
      InitDeclarator(dt);
    }
    label_24:;
        // Finished with a typedefDeclaration??
        if (!(typedefParsingStack.empty()) && typedefParsingStack.back()) {
            popTypedef();
        }
  }

  void InitDeclarator(DeclRef dt) {
                                        DeclRef dec;
    dec = Declarator(dt, nullptr);
    switch (ntk()) {
    case 155:
      jj_consume_token(155);
      Initializer();
      break;
    default:
      jj_la1[83] = jj_gen;
    }
        if (!(typedefParsingStack.empty()) && typedefParsingStack.back()) {
            addTypedef(dec->getName(), dec->getDataType());
        } else {
            if (isFunctionDefinition(dt->getDataType())) {
                addDef(functions, dec->getName(), dec->getDataType());
            }
        }
  }

  void StructDeclaration(JType comp) {
    DeclRef dt = nullptr;
    DeclRef dec = decl();
    switch (ntk()) {
    case LINE: case LINEALT:
      LineDef();
      break;
    case STATICASSERT:
      StaticAssert();
      break;
    case PRAGMA: case PRAGMA_FUNC:
      PragmaSpec();
      break;
    default:
      jj_la1[86] = jj_gen;
      if (jj_2_24(1)) {
        if (jj_2_23(1)) {
          dt = SpecifierQualifierList();
        }
        switch (ntk()) {
        case VOLATILE: case STATIC: case CONST: case DECLSPEC: case PRAGMA: case PRAGMA_FUNC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case STATICASSERT: case PTR64: case PTR32: case W64: case NEAR: case FAR: case LINE: case LINEALT: case IDENTIFIER: case 149: case 151: case 154: case 157: case 158:
          StructDeclaratorList(dt, comp);
                                                                   dt= nullptr;
          break;
        default:
          jj_la1[84] = jj_gen;
        }
        switch (ntk()) {
        case ALIGNAS: case ATTRIBUTE: case ASM: case 151:
          AttributeSpecList(dec);
          break;
        default:
          jj_la1[85] = jj_gen;
        }
        jj_consume_token(148);
        if (dt != nullptr) { // dt was not used up
            if (length(dt->getDataType()) > 0) {
                compAdd(comp, dt->getDataType(), jstring(), std::nullopt);
            } else {
                addNearParseMessage(u"BAD data type struct size  " + objectText(dt));
            }
        }
      } else {
        jj_consume_token(-1);
        throw ParseException();
      }
    }
  }

  DeclRef SpecifierQualifierList() {
    DeclRef dt = decl();
    DeclRef sdt= nullptr;
    switch (ntk()) {
    case UNSIGNED: case DOUBLE: case SIGNED: case FLOAT: case SHORT: case LONG: case INT8: case INT16: case INT32: case INT64: case BOOL: case VOID: case CHAR: case INT:
      dt = BuiltInDeclarationSpecifier(dt);
      if (jj_2_25(2147483647)) {
        dt = TypeQualifierList(dt);
      }
      break;
    default:
      jj_la1[88] = jj_gen;
      if (jj_2_28(1)) {
        dt = TypeSpecifier(dt);
        if (jj_2_26(2147483647) && (dt == nullptr || dt->getDataType() == nullptr)) {
          sdt = SpecifierQualifierList();
        }
        switch (ntk()) {
        case VOLATILE: case STATIC: case CONST: case DECLSPEC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case 151:
          sdt = TypeQualifier(sdt != nullptr ? sdt : dt);
          break;
        default:
          jj_la1[87] = jj_gen;
        }
      } else {
        switch (ntk()) {
        case VOLATILE: case STATIC: case CONST: case DECLSPEC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case 151:
          dt = TypeQualifier(dt);
          if (jj_2_27(2147483647)) {
            sdt = SpecifierQualifierList();
          }
          break;
        default:
          jj_la1[89] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
        }
      }
    }
        if (sdt == nullptr) {
            // dataTypeStack.push(dt.getDataType()): a stack nothing reads
            return dt;
        }
        return sdt;
    std::unreachable();
  }

  void StructDeclaratorList(DeclRef dt, JType comp) {
    StructDeclarator(dt, comp);
    for (;;) {
      switch (ntk()) {
      case 153:
        break;
      default:
        jj_la1[90] = jj_gen;
        goto label_25;
      }
      jj_consume_token(153);
      StructDeclarator(dt, comp);
    }
    label_25:;
  }

  void StructDeclarator(DeclRef dt, JType comp) {
    DeclRef dec= nullptr;
    Value bitSizeObj;
    switch (ntk()) {
    case LINE: case LINEALT:
      LineDef();
      break;
    case STATICASSERT:
      StaticAssert();
      break;
    case VOLATILE: case STATIC: case CONST: case DECLSPEC: case PRAGMA: case PRAGMA_FUNC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case IDENTIFIER: case 149: case 151: case 154: case 157: case 158:
      if (jj_2_29(3)) {
        dec = Declarator(dt, comp);
        switch (ntk()) {
        case 154:
          jj_consume_token(154);
          bitSizeObj = ConstantExpression();
               setBitFieldSize(dec, getConstantValue(bitSizeObj,-1));
          break;
        default:
          jj_la1[91] = jj_gen;
        }
      } else {
        switch (ntk()) {
        case 154:
          jj_consume_token(154);
          bitSizeObj = ConstantExpression();
               {
                 const int bitSize = getConstantValue(bitSizeObj,-1);
                 dec = decl(dt);
                 setBitFieldSize(dec, bitSize);
               }
          break;
        default:
          jj_la1[92] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
        }
      }
        try {
            handlerAdd(comp, dec);
        } catch (const JavaThrowable& e) {
            if (e.error || e.cls != u"java.lang.IllegalArgumentException") throw;
            addNearParseMessage(u"Bad structure size " + dec->getName() + u"  length=" + jdec(length(dec->getDataType())));
        }
      break;
    default:
      jj_la1[93] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
  }

  JType EnumSpecifier() {
    TokenRef t= nullptr;
    JType dt;
    std::optional<std::vector<EnumMember>> list;
    DeclRef attributeDecl = decl();
    DeclRef typeDecl = nullptr;
    bool isPacked = false;
    jj_consume_token(ENUM);
    if (jj_2_30(2)) {
      AttributeSpecList(attributeDecl);
    }
    if (jj_2_35(4)) {
      switch (ntk()) {
      case IDENTIFIER:
        t = jj_consume_token(IDENTIFIER);
        break;
      default:
        jj_la1[94] = jj_gen;
      }
      if (jj_2_31(2)) {
        jj_consume_token(154);
        typeDecl = TypeName();
      }
      jj_consume_token(146);
      list = EnumeratorList();
      jj_consume_token(147);
      if (jj_2_32(2)) {
        AttributeSpecList(attributeDecl);
      }
            isPacked = attributeDecl->hasQualifier(PACKED);
            dt = allocateEnumDT(t, typeDecl, list, isPacked);
    } else {
      switch (ntk()) {
      case IDENTIFIER:
        t = jj_consume_token(IDENTIFIER);
        if (jj_2_33(2)) {
          jj_consume_token(154);
          typeDecl = TypeName();
        }
        if (jj_2_34(2)) {
          AttributeSpecList(attributeDecl);
        }
            dt= getEnumDef(t->image);
            // not defined yet, define an empty one
            if (dt == nullptr) {
                isPacked = attributeDecl->hasQualifier(PACKED);
                dt = allocateEnumDT(t, typeDecl, std::nullopt, isPacked);
            }
        break;
      default:
        jj_la1[95] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
    }
        return dt;
    std::unreachable();
  }

  std::vector<EnumMember> EnumeratorList() {
    int value= 0;
    std::vector<EnumMember> list;
    for (;;) {
      switch (ntk()) {
      case INTEGER_LITERAL: case PRAGMA: case PRAGMA_FUNC: case STATICASSERT: case LINE: case LINEALT: case IDENTIFIER:
        break;
      default:
        jj_la1[96] = jj_gen;
        goto label_26;
      }
      switch (ntk()) {
      case LINE: case LINEALT:
        LineDef();
        break;
      case PRAGMA: case PRAGMA_FUNC:
        PragmaSpec();
        break;
      case STATICASSERT:
        StaticAssert();
        break;
      case INTEGER_LITERAL: case IDENTIFIER:
        value = Enumerator(list, value);
        switch (ntk()) {
        case 153:
          jj_consume_token(153);
          break;
        default:
          jj_la1[97] = jj_gen;
        }
                                                     value++;
        break;
      default:
        jj_la1[98] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
    }
    label_26:;
        return list;
    std::unreachable();
  }

  int Enumerator(std::vector<EnumMember>& list, int value) {
    TokenRef t = nullptr;
    Value obj = nullptr;
    int evalue;
    switch (ntk()) {
    case IDENTIFIER:
      t = jj_consume_token(IDENTIFIER);
      switch (ntk()) {
      case 155:
        jj_consume_token(155);
        obj = ConstantExpression();
        break;
      default:
        jj_la1[99] = jj_gen;
      }
        evalue = getConstantValue(obj,value);
        value = evalue;  // (an Integer, never null)
        list.push_back(EnumMember{t->image, value});
        return value;
    case INTEGER_LITERAL:
      t = jj_consume_token(INTEGER_LITERAL);
      switch (ntk()) {
      case 155:
        jj_consume_token(155);
        obj = ConstantExpression();
        break;
      default:
        jj_la1[100] = jj_gen;
      }
        evalue = getConstantValue(obj,value);
        value = evalue;  // (an Integer, never null)
        list.push_back(EnumMember{t->image, value});
        return value;
    default:
      jj_la1[101] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
    std::unreachable();
  }

  DeclRef Declarator(DeclRef dt, JType container) {
    DeclRef dec= nullptr;
    switch (ntk()) {
    case VOLATILE: case STATIC: case CONST: case DECLSPEC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case 151:
      dt = TypeQualifierList(dt);
      break;
    default:
      jj_la1[102] = jj_gen;
    }
    switch (ntk()) {
    case 157: case 158:
      dt = Pointer(dt);
      break;
    default:
      jj_la1[103] = jj_gen;
    }
    dec = DirectDeclarator(dt, container);
    switch (ntk()) {
    case ALIGNAS: case ATTRIBUTE: case ASM: case 151:
      AttributeSpecList(dec);
      break;
    default:
      jj_la1[104] = jj_gen;
    }
        return dec;
    std::unreachable();
  }

  DeclRef DirectDeclarator(DeclRef dt, JType container) {
    TokenRef t;
    DeclRef dec= nullptr;
    DeclRef funcDec= nullptr;
    JType funcDT= nullptr;
    Value obj = nullptr;
    std::vector<int> list;
    switch (ntk()) {
    case PRAGMA: case PRAGMA_FUNC:
      PragmaSpec();
      break;
    default:
      jj_la1[105] = jj_gen;
    }
    switch (ntk()) {
    case IDENTIFIER:
      t = jj_consume_token(IDENTIFIER);
                                     dec= decl(dt, t->image);
      break;
    case 149:
      jj_consume_token(149);
      dec = Declarator(decl(funcDT=newAnonymousFunction(funcDT)), nullptr);
      jj_consume_token(150);

      break;
    default:
      jj_la1[106] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
          lastDataType = dec->getDataType();
    for (;;) {
      switch (ntk()) {
      case 151:
        break;
      default:
        jj_la1[107] = jj_gen;
        goto label_27;
      }
      jj_consume_token(151);
      switch (ntk()) {
      case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case SIZEOF: case ALIGNOF: case IDENTIFIER: case 149: case 157: case 158: case 161: case 162: case 188: case 189: case 190: case 191:
        obj = ConditionalExpression();
        break;
      default:
        jj_la1[108] = jj_gen;
      }
      jj_consume_token(152);
                    // make a new array given value on constant expression
                    int size = getConstantValue(obj, 0);  // (never null: no "BAD ARRAY SIZE!")
                    list.insert(list.begin(), size);
    }
    label_27:;
            if (list.size() > 0) {
            setDataType(dec, dt->getDataType());
            for (const int iSize : list) {
                JType decDt = dec->getDataType();
                setDataType(dec, newArray(decDt, iSize, length(decDt)));
            }
            //System.out.println("Array expr: for " + dec->getName() + " make an array " + dt->getName() + "["+size+"]");
            }
    for (;;) {
      switch (ntk()) {
      case 149:
        break;
      default:
        jj_la1[109] = jj_gen;
        goto label_28;
      }
      if (jj_2_36(3)) {
        jj_consume_token(149);
        funcDec = ParameterTypeList(funcDT=newAnonymousFunction(funcDT), dt->getDataType());
        jj_consume_token(150);

      } else {
        switch (ntk()) {
        case 149:
          jj_consume_token(149);
          switch (ntk()) {
          case IDENTIFIER:
            IdentifierList(funcDT=newAnonymousFunction(funcDT), dt->getDataType());
            break;
          default:
            jj_la1[110] = jj_gen;
          }
          jj_consume_token(150);
                //System.out.println(
                //    "ID List: for " + dec->getName() + " make a function " + dt->getName());
                funcDec= decl(funcDT=newAnonymousFunction(funcDT), jstring(u"__paramIDList__"));
          break;
        default:
          jj_la1[111] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
        }
      }
    }
    label_28:;
        if (funcDec != nullptr) {
              // functions in containers stay anonymous
              if (container == nullptr) {
                if (!setName(funcDT, dec->getName())) throw ParseException(u"duplicate name " + dec->getName());  // InvalidNameException
              }
                funcDec->setName(dec->getName());
                if (dec->getDataType() != nullptr) {
                    setDataType(funcDec, dec->getDataType());
                }
            JType retDT = dt->getDataType();
            checkReturnDataType(retDT);
            setReturnType(funcDT, retDT);
            // get qualifiers and apply them
            applyFunctionQualifiers(dt, funcDT);
            dec= funcDec;
            defineAndReplaceFunction(dec, funcDT);
        }

        return dec;
    std::unreachable();
  }

  DeclRef Pointer(DeclRef dec) {
    switch (ntk()) {
    case 157:
      jj_consume_token(157);
      break;
    case 158:
      jj_consume_token(158);
      break;
    default:
      jj_la1[112] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
    switch (ntk()) {
    case VOLATILE: case STATIC: case CONST: case DECLSPEC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case 151:
      dec = TypeQualifierList(dec);
      break;
    default:
      jj_la1[113] = jj_gen;
    }
    switch (ntk()) {
    case 157: case 158:
      dec = Pointer(dec);
      break;
    default:
      jj_la1[114] = jj_gen;
    }
        // TODO: is this right?
        setDataType(dec, getPointer(dec->getDataType()));
        return dec;
    std::unreachable();
  }

  DeclRef TypeQualifierList(DeclRef dec) {
    for (;;) {
      dec = TypeQualifier(dec);
      switch (ntk()) {
      case VOLATILE: case STATIC: case CONST: case DECLSPEC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case 151:
        break;
      default:
        jj_la1[115] = jj_gen;
        goto label_29;
      }
    }
    label_29:;
        return dec;
    std::unreachable();
  }

  DeclRef ParameterTypeList(JType funcDT, JType retDT) {
    std::vector<DeclRef> list;
    TokenRef varargs= nullptr;
    list = ParameterList();
    switch (ntk()) {
    case 153:
      jj_consume_token(153);
      varargs = jj_consume_token(159);
      break;
    default:
      jj_la1[116] = jj_gen;
    }
        checkReturnDataType(retDT);
        if (funcDT == nullptr) {
            funcDT= mk_.function(getCurrentCategoryPath(u"functions"), U8(ANONYMOUS_FUNC_PREFIX));
        }
        if (isDB(funcDT)) throw_java(u"java.lang.UnsupportedOperationException", std::nullopt);
        funcDT->varargs = varargs!=nullptr;
        DeclRef firstDeclaration = nullptr;
        std::vector<DataType::Parameter> variables;
        if (list.size() == 1) {
            firstDeclaration = list[0];
        }
        for (std::size_t i= 0; i < list.size(); i++) {
            DeclRef dec= list[i];
            JType varDT = dec->getDataType();

            // if this is a single void parameter, empty the parameter variable list
            //
            if (list.size() == 1 && isVoidDataType(varDT)) {
                variables.clear();
                break;
            }
            variables.push_back(parameterDefinition(dec->getName(), dec->getDataType()));
        }
        setReturnType(funcDT, retDT);
        setArguments(funcDT, std::move(variables));
        DeclRef dec = decl(funcDT);
        if (firstDeclaration != nullptr) {
            dec->addQualifiers(*firstDeclaration);
        }
        return dec;
    std::unreachable();
  }

  std::vector<DeclRef> ParameterList() {
    std::vector<DeclRef> list;
    ParameterDeclaration(list);
    for (;;) {
      if (!jj_2_37(2)) goto label_30;
      jj_consume_token(153);
      ParameterDeclaration(list);
    }
    label_30:;
        return list;
    std::unreachable();
  }

  void ParameterDeclaration(std::vector<DeclRef>& list) {
    DeclRef dt = decl();
    DeclRef dec= decl();
    dt = DeclarationSpecifiers(dec);
    if (jj_2_38(2147483647)) {
      dec = Declarator(dt, nullptr);
    } else {
      switch (ntk()) {
      case 149: case 151: case 157: case 158:
        dec = AbstractDeclarator(dt);
        break;
      default:
        jj_la1[117] = jj_gen;
      }
    }
    switch (ntk()) {
    case 155:
      jj_consume_token(155);
      jj_consume_token(INTEGER_LITERAL);
      break;
    default:
      jj_la1[118] = jj_gen;
    }
    switch (ntk()) {
    case PRAGMA: case PRAGMA_FUNC:
      PragmaSpec();
      break;
    default:
      jj_la1[119] = jj_gen;
    }
        if (dec == nullptr) {
            dec = decl(dt);
        }
        JType decDT = dec->getDataType();
        if (decDT != nullptr) {
            if (length(decDT) < 0  && !(isFunctionDefinition(decDT) || (isTypeDef(decDT) && isFunctionDefinition(targetOf(decDT))))) {
               throw ParseException(u"'"+name(decDT)+u"'" + u" is not fixed length.  Function parameters must use fixed length data type.");
            } else {
               list.push_back(dec);
            }
        }
  }

  void IdentifierList(JType funcDT, JType retDT) {
    TokenRef t;
        std::vector<jstring> list;
    t = jj_consume_token(IDENTIFIER);
                                      list.push_back(t->image);
    for (;;) {
      switch (ntk()) {
      case 153:
        break;
      default:
        jj_la1[120] = jj_gen;
        goto label_31;
      }
      jj_consume_token(153);
      t = jj_consume_token(IDENTIFIER);
                                          list.push_back(t->image);
    }
    label_31:;
        checkReturnDataType(retDT);
        std::vector<DataType::Parameter> variables;
        for (std::size_t i= 0; i < list.size(); i++) {
            // TODO need a data type
            variables.push_back(parameterDefinition(list[i], nullptr));
        }
        setReturnType(funcDT, retDT);
        setArguments(funcDT, std::move(variables));
  }

  void Initializer() {
    switch (ntk()) {
    case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case SIZEOF: case ALIGNOF: case IDENTIFIER: case 149: case 157: case 158: case 161: case 162: case 188: case 189: case 190: case 191:
      AssignmentExpression();
      break;
    case 146:
      jj_consume_token(146);
      InitializerList();
      switch (ntk()) {
      case 153:
        jj_consume_token(153);
        break;
      default:
        jj_la1[121] = jj_gen;
      }
      jj_consume_token(147);
      break;
    default:
      jj_la1[122] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
  }

  void InitializerList() {
    switch (ntk()) {
    case 151: case 160:
      Designation();
      break;
    default:
      jj_la1[123] = jj_gen;
    }
    Initializer();
    switch (ntk()) {
    case 153:
      jj_consume_token(153);
      InitializerList();
      break;
    default:
      jj_la1[124] = jj_gen;
    }
  }

  void Designation() {
    DesignatorList();
    jj_consume_token(155);
  }

  void DesignatorList() {
    Designator();
    switch (ntk()) {
    case 151: case 160:
      DesignatorList();
      break;
    default:
      jj_la1[125] = jj_gen;
    }
  }

  void Designator() {
    switch (ntk()) {
    case 151:
      jj_consume_token(151);
      ConstantExpression();
      jj_consume_token(152);
      break;
    case 160:
      jj_consume_token(160);
      jj_consume_token(IDENTIFIER);
      break;
    default:
      jj_la1[126] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
  }

  DeclRef TypeName() {
    DeclRef dec = nullptr;
    dec = SpecifierQualifierList();
    switch (ntk()) {
    case 149: case 151: case 157: case 158:
      dec = AbstractDeclarator(decl(dec));
      break;
    default:
      jj_la1[127] = jj_gen;
    }
       return dec;
    std::unreachable();
  }

  DeclRef AbstractDeclarator(DeclRef dt) {
    DeclRef dec= nullptr;
    if (jj_2_39(3)) {
      dec = DirectAbstractDeclarator(dt);
                                             return dec;
    } else {
      switch (ntk()) {
      case 157: case 158:
        dt = Pointer(dt);
        switch (ntk()) {
        case 149: case 151:
          dec = DirectAbstractDeclarator(dt);
                                                              return dec;
          break;
        default:
          jj_la1[128] = jj_gen;
        }
        break;
      default:
        jj_la1[129] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
    }
      return decl(dt);
    std::unreachable();
  }

  DeclRef DirectAbstractDeclarator(DeclRef dt) {
    DeclRef dec= dt;
    DeclRef paramDec= nullptr;
    JType funcDT = nullptr;
    Value constObj = nullptr;
    std::vector<int> list;
    if (jj_2_41(2)) {
      jj_consume_token(149);
              funcDT = newAnonymousFunction(nullptr); dec = decl(funcDT);
      dec = AbstractDeclarator(dec);
      jj_consume_token(150);
    } else {
      switch (ntk()) {
      case 151:
        jj_consume_token(151);
        switch (ntk()) {
        case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case SIZEOF: case ALIGNOF: case IDENTIFIER: case 149: case 157: case 158: case 161: case 162: case 188: case 189: case 190: case 191:
          constObj = ConstantExpression();
          break;
        default:
          jj_la1[130] = jj_gen;
        }
        jj_consume_token(152);
           // TODO: create an array
           list.insert(list.begin(), getConstantValue(constObj, 0));
        break;
      case 149:
        jj_consume_token(149);
        if (jj_2_40(1)) {
                funcDT = newAnonymousFunction(nullptr);
          dec = ParameterTypeList(funcDT, dt->getDataType());
        }
        jj_consume_token(150);
          // (FunctionDefinitionDataType) dec.getDataType()
          funcDT = dec->getDataType();
          if (funcDT && !(isFunctionDefinition(funcDT) && !isDB(funcDT))) throw_java(u"java.lang.ClassCastException", std::nullopt);
          setDataType(dec, getPointer(funcDT));
        break;
      default:
        jj_la1[131] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
    }
    for (;;) {
      switch (ntk()) {
      case 151:
        break;
      default:
        jj_la1[132] = jj_gen;
        goto label_32;
      }
      jj_consume_token(151);
      switch (ntk()) {
      case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case SIZEOF: case ALIGNOF: case IDENTIFIER: case 149: case 157: case 158: case 161: case 162: case 188: case 189: case 190: case 191:
        constObj = ConstantExpression();
        break;
      default:
        jj_la1[133] = jj_gen;
      }
      jj_consume_token(152);
              // TODO: create an array
               int size = getConstantValue(constObj, 0);
               list.insert(list.begin(), size);
    }
    label_32:;
        if (list.size() > 0) {
            for (const int iSize : list) {
                JType decDt = dec->getDataType();
                setDataType(dec, newArray(decDt, iSize, length(decDt)));
            }
        }
    for (;;) {
      switch (ntk()) {
      case 149:
        break;
      default:
        jj_la1[134] = jj_gen;
        goto label_33;
      }
      jj_consume_token(149);
      if (jj_2_42(1)) {
        paramDec = ParameterTypeList(funcDT, dt->getDataType());
      }
      jj_consume_token(150);
           dec = (funcDT != nullptr ? dec : paramDec);
    }
    label_33:;
        if (funcDT != nullptr) {
            // get qualifiers and apply them
            const std::vector<int> dtQualifiers = dt->getQualifiers();
            if (dtQualifiers.empty()) {
                dt = dec;
            }
            applyFunctionQualifiers(dt, funcDT);
            defineAndReplaceFunction(dec, funcDT);
        }
        return dec;
    std::unreachable();
  }

  JType TypedefName() {
    TokenRef t;
    t = jj_consume_token(IDENTIFIER);
        return getType(t->image);
    std::unreachable();
  }

  void Statement() {
    if (jj_2_43(2)) {
      AsmStatement();
    } else if (jj_2_44(3)) {
      DeclarationList();
    } else if (jj_2_45(2)) {
      LabeledStatement();
    } else {
      switch (ntk()) {
      case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case SIZEOF: case ALIGNOF: case IDENTIFIER: case 148: case 149: case 157: case 158: case 161: case 162: case 188: case 189: case 190: case 191:
        ExpressionStatement();
        break;
      case 146:
        CompoundStatement();
        break;
      case SWITCH: case IF:
        SelectionStatement();
        break;
      case WHILE: case FOR: case DO:
        IterationStatement();
        break;
      case CONTINUE: case RETURN: case BREAK: case GOTO:
        JumpStatement();
        break;
      case ASM:
        AsmStatement();
        break;
      case PRAGMA: case PRAGMA_FUNC:
        PragmaSpec();
        break;
      case STATICASSERT:
        StaticAssert();
        break;
      default:
        jj_la1[135] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
    }
  }

  void LabeledStatement() {
    switch (ntk()) {
    case IDENTIFIER:
      jj_consume_token(IDENTIFIER);
      jj_consume_token(154);
      Statement();
      break;
    case CASE:
      jj_consume_token(CASE);
      ConstantExpression();
      jj_consume_token(154);
      Statement();
      break;
    case DFLT:
      jj_consume_token(DFLT);
      jj_consume_token(154);
      Statement();
      break;
    default:
      jj_la1[136] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
  }

  void ExpressionStatement() {
    switch (ntk()) {
    case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case SIZEOF: case ALIGNOF: case IDENTIFIER: case 149: case 157: case 158: case 161: case 162: case 188: case 189: case 190: case 191:
      Expression();
      break;
    default:
      jj_la1[137] = jj_gen;
    }
    jj_consume_token(148);
  }

  void CompoundStatement() {
    jj_consume_token(146);
    if (jj_2_46(1)) {
      StatementList();
    }
    jj_consume_token(147);
  }

  void StatementList() {
    for (;;) {
      switch (ntk()) {
      case LINE: case LINEALT:
        LineDef();
        break;
      default:
        jj_la1[138] = jj_gen;
        if (jj_2_47(1)) {
          Statement();
        } else {
          jj_consume_token(-1);
          throw ParseException();
        }
      }
      if (!jj_2_48(1)) goto label_34;
    }
    label_34:;
  }

  void AsmStatement() {
   DeclRef dec = decl();
    jj_consume_token(ASM);
    switch (ntk()) {
    case VOLATILE: case STATIC: case CONST: case DECLSPEC: case READABLETO: case CDECL: case STDCALL: case FASTCALL: case VECTORCALL: case RUSTCALL: case PASCALCALL: case NORETURN: case ALIGNAS: case UNALIGNED: case PACKED: case ATTRIBUTE: case EXTENSION: case RESTRICT: case ASM: case INLINE: case PTR64: case PTR32: case W64: case NEAR: case FAR: case 151:
      TypeQualifier(dec);
      break;
    default:
      jj_la1[139] = jj_gen;
    }
    AsmLine();
  }

  void AsmLine() {
    DeclRef dec = decl();
    for (;;) {
      switch (ntk()) {
      case IDENTIFIER:
        jj_consume_token(IDENTIFIER);
        break;
      case STRING_LITERAL:
        jj_consume_token(STRING_LITERAL);
        break;
      case INTEGER_LITERAL:
        jj_consume_token(INTEGER_LITERAL);
        break;
      case ATTRIBUTE:
        jj_consume_token(ATTRIBUTE);
        break;
      case UNSIGNED: case DOUBLE: case SIGNED: case FLOAT: case SHORT: case LONG: case INT8: case INT16: case INT32: case INT64: case BOOL: case VOID: case CHAR: case INT:
        BuiltInTypeSpecifier(dec);
        break;
      case 156:
        jj_consume_token(156);
        break;
      case 161:
        jj_consume_token(161);
        break;
      case 162:
        jj_consume_token(162);
        break;
      case 153:
        jj_consume_token(153);
        break;
      case 154:
        jj_consume_token(154);
        break;
      case 157:
        jj_consume_token(157);
        break;
      case 151:
        jj_consume_token(151);
        AsmLine();
        jj_consume_token(152);
        break;
      case 149:
        jj_consume_token(149);
        AsmLine();
        jj_consume_token(150);
        break;
      case 146:
        jj_consume_token(146);
        AsmLine();
        jj_consume_token(147);
        break;
      default:
        jj_la1[140] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
      switch (ntk()) {
      case INTEGER_LITERAL: case STRING_LITERAL: case UNSIGNED: case DOUBLE: case SIGNED: case ATTRIBUTE: case FLOAT: case SHORT: case LONG: case INT8: case INT16: case INT32: case INT64: case BOOL: case VOID: case CHAR: case INT: case IDENTIFIER: case 146: case 149: case 151: case 153: case 154: case 156: case 157: case 161: case 162:
        break;
      default:
        jj_la1[141] = jj_gen;
        goto label_35;
      }
    }
    label_35:;
  }

  void SelectionStatement() {
    switch (ntk()) {
    case IF:
      jj_consume_token(IF);
      jj_consume_token(149);
      Expression();
      jj_consume_token(150);
      Statement();
      if (jj_2_49(2)) {
        jj_consume_token(ELSE);
        Statement();
      }
      break;
    case SWITCH:
      jj_consume_token(SWITCH);
      jj_consume_token(149);
      Expression();
      jj_consume_token(150);
      Statement();
      break;
    default:
      jj_la1[142] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
  }

  void IterationStatement() {
    switch (ntk()) {
    case WHILE:
      jj_consume_token(WHILE);
      jj_consume_token(149);
      Expression();
      jj_consume_token(150);
      Statement();
      break;
    case DO:
      jj_consume_token(DO);
      Statement();
      jj_consume_token(WHILE);
      jj_consume_token(149);
      Expression();
      jj_consume_token(150);
      jj_consume_token(148);
      break;
    case FOR:
      jj_consume_token(FOR);
      jj_consume_token(149);
      switch (ntk()) {
      case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case SIZEOF: case ALIGNOF: case IDENTIFIER: case 149: case 157: case 158: case 161: case 162: case 188: case 189: case 190: case 191:
        Expression();
        break;
      default:
        jj_la1[143] = jj_gen;
      }
      jj_consume_token(148);
      switch (ntk()) {
      case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case SIZEOF: case ALIGNOF: case IDENTIFIER: case 149: case 157: case 158: case 161: case 162: case 188: case 189: case 190: case 191:
        Expression();
        break;
      default:
        jj_la1[144] = jj_gen;
      }
      jj_consume_token(148);
      switch (ntk()) {
      case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case SIZEOF: case ALIGNOF: case IDENTIFIER: case 149: case 157: case 158: case 161: case 162: case 188: case 189: case 190: case 191:
        Expression();
        break;
      default:
        jj_la1[145] = jj_gen;
      }
      jj_consume_token(150);
      Statement();
      break;
    default:
      jj_la1[146] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
  }

  void JumpStatement() {
    switch (ntk()) {
    case GOTO:
      jj_consume_token(GOTO);
      jj_consume_token(IDENTIFIER);
      jj_consume_token(148);
      break;
    case CONTINUE:
      jj_consume_token(CONTINUE);
      jj_consume_token(148);
      break;
    case BREAK:
      jj_consume_token(BREAK);
      jj_consume_token(148);
      break;
    case RETURN:
      jj_consume_token(RETURN);
      switch (ntk()) {
      case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case SIZEOF: case ALIGNOF: case IDENTIFIER: case 149: case 157: case 158: case 161: case 162: case 188: case 189: case 190: case 191:
        Expression();
        break;
      default:
        jj_la1[147] = jj_gen;
      }
      jj_consume_token(148);
      break;
    default:
      jj_la1[148] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
  }

  Value Expression() {
   Value obj = nullptr;
    obj = AssignmentExpression();
    for (;;) {
      switch (ntk()) {
      case 153:
        break;
      default:
        jj_la1[149] = jj_gen;
        goto label_36;
      }
      jj_consume_token(153);
      obj = AssignmentExpression();
    }
    label_36:;
        return obj;
    std::unreachable();
  }

  Value AssignmentExpression() {
   Value obj = nullptr;
    if (jj_2_50(2147483647)) {
      UnaryExpression();
      AssignmentOperator();
      obj = AssignmentExpression();
    } else if (jj_2_51(3)) {
      obj = ConditionalExpression();
    } else {
      jj_consume_token(-1);
      throw ParseException();
    }
    switch (ntk()) {
    case PRAGMA: case PRAGMA_FUNC:
      PragmaSpec();
      break;
    default:
      jj_la1[150] = jj_gen;
    }
        return obj;
    std::unreachable();
  }

  void AssignmentOperator() {
    switch (ntk()) {
    case 155:
      jj_consume_token(155);
      break;
    case 163:
      jj_consume_token(163);
      break;
    case 164:
      jj_consume_token(164);
      break;
    case 165:
      jj_consume_token(165);
      break;
    case 166:
      jj_consume_token(166);
      break;
    case 167:
      jj_consume_token(167);
      break;
    case 168:
      jj_consume_token(168);
      break;
    case 169:
      jj_consume_token(169);
      break;
    case 170:
      jj_consume_token(170);
      break;
    case 171:
      jj_consume_token(171);
      break;
    case 172:
      jj_consume_token(172);
      break;
    default:
      jj_la1[151] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
  }

  Value ConditionalExpression() {
    Value obj = nullptr;
    Value objTrue = nullptr, objFalse = nullptr;
    obj = LogicalORExpression();
    switch (ntk()) {
    case 173:
      jj_consume_token(173);
      objTrue = Expression();
      jj_consume_token(154);
      objFalse = ConditionalExpression();
                                                                                                  obj = computeTernaryValue(obj, objTrue, objFalse);
      break;
    default:
      jj_la1[152] = jj_gen;
    }
        return obj;
    std::unreachable();
  }

  Value ConstantExpression() {
    Value obj = nullptr;
    obj = ConditionalExpression();
        return obj;
    std::unreachable();
  }

  Value LogicalORExpression() {
   Value obj = nullptr, obj2 = nullptr; TokenRef op = nullptr;
    obj = LogicalANDExpression();
    for (;;) {
      switch (ntk()) {
      case 174:
        break;
      default:
        jj_la1[153] = jj_gen;
        goto label_37;
      }
      op = jj_consume_token(174);
      obj2 = LogicalANDExpression();
                                                                           obj = computeBinaryValue(obj, op, obj2);
    }
    label_37:;
        return obj;
    std::unreachable();
  }

  Value LogicalANDExpression() {
    Value obj = nullptr, obj2 = nullptr; TokenRef op = nullptr;
    obj = InclusiveORExpression();
    for (;;) {
      switch (ntk()) {
      case 175:
        break;
      default:
        jj_la1[154] = jj_gen;
        goto label_38;
      }
      op = jj_consume_token(175);
      obj2 = InclusiveORExpression();
                                                                           obj = computeBinaryValue(obj, op, obj2);
    }
    label_38:;
        return obj;
    std::unreachable();
  }

  Value InclusiveORExpression() {
    Value obj = nullptr, obj2 = nullptr; TokenRef op = nullptr;
    obj = ExclusiveORExpression();
    for (;;) {
      switch (ntk()) {
      case 176:
        break;
      default:
        jj_la1[155] = jj_gen;
        goto label_39;
      }
      op = jj_consume_token(176);
      obj2 = ExclusiveORExpression();
                                                                          obj = computeBinaryValue(obj, op, obj2);
    }
    label_39:;
        return obj;
    std::unreachable();
  }

  Value ExclusiveORExpression() {
    Value obj = nullptr, obj2 = nullptr; TokenRef op = nullptr;
    obj = ANDExpression();
    for (;;) {
      switch (ntk()) {
      case 177:
        break;
      default:
        jj_la1[156] = jj_gen;
        goto label_40;
      }
      op = jj_consume_token(177);
      obj2 = ANDExpression();
                                                          obj = computeBinaryValue(obj, op, obj2);
    }
    label_40:;
        return obj;
    std::unreachable();
  }

  Value ANDExpression() {
    Value obj = nullptr, obj2 = nullptr; TokenRef op = nullptr;
    obj = EqualityExpression();
    for (;;) {
      switch (ntk()) {
      case 158:
        break;
      default:
        jj_la1[157] = jj_gen;
        goto label_41;
      }
      op = jj_consume_token(158);
      obj2 = EqualityExpression();
                                                                    obj = computeBinaryValue(obj, op, obj2);
    }
    label_41:;
        return obj;
    std::unreachable();
  }

  Value EqualityExpression() {
    Value obj = nullptr, obj2 = nullptr; TokenRef op = nullptr;
    obj = RelationalExpression();
    for (;;) {
      switch (ntk()) {
      case 178: case 179:
        break;
      default:
        jj_la1[158] = jj_gen;
        goto label_42;
      }
      switch (ntk()) {
      case 178:
        op = jj_consume_token(178);
        break;
      case 179:
        op = jj_consume_token(179);
        break;
      default:
        jj_la1[159] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
      obj2 = RelationalExpression();
                                                           obj = computeBinaryValue(obj, op, obj2);
    }
    label_42:;
        return obj;
    std::unreachable();
  }

  Value RelationalExpression() {
    Value obj = nullptr, obj2 = nullptr; TokenRef op = nullptr;
    obj = ShiftExpression();
    for (;;) {
      switch (ntk()) {
      case 180: case 181: case 182: case 183:
        break;
      default:
        jj_la1[160] = jj_gen;
        goto label_43;
      }
      switch (ntk()) {
      case 180:
        op = jj_consume_token(180);
        break;
      case 181:
        op = jj_consume_token(181);
        break;
      case 182:
        op = jj_consume_token(182);
        break;
      case 183:
        op = jj_consume_token(183);
        break;
      default:
        jj_la1[161] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
      obj2 = ShiftExpression();
                                                                     obj = computeBinaryValue(obj, op, obj2);
    }
    label_43:;
        return obj;
    std::unreachable();
  }

  Value ShiftExpression() {
   Value obj = nullptr, obj2 = nullptr; TokenRef op = nullptr;
    obj = AdditiveExpression();
    for (;;) {
      switch (ntk()) {
      case 184: case 185:
        break;
      default:
        jj_la1[162] = jj_gen;
        goto label_44;
      }
      switch (ntk()) {
      case 184:
        op = jj_consume_token(184);
        break;
      case 185:
        op = jj_consume_token(185);
        break;
      default:
        jj_la1[163] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
      obj2 = AdditiveExpression();
         obj = computeBinaryValue(obj, op, obj2);
    }
    label_44:;
        return obj;
    std::unreachable();
  }

  Value AdditiveExpression() {
    Value obj = nullptr, obj2 = nullptr; TokenRef op = nullptr;
    obj = MultiplicativeExpression();
    for (;;) {
      switch (ntk()) {
      case 161: case 162:
        break;
      default:
        jj_la1[164] = jj_gen;
        goto label_45;
      }
      switch (ntk()) {
      case 161:
        op = jj_consume_token(161);
        break;
      case 162:
        op = jj_consume_token(162);
        break;
      default:
        jj_la1[165] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
      obj2 = MultiplicativeExpression();
        obj = computeBinaryValue(obj, op, obj2);
    }
    label_45:;
        return obj;
    std::unreachable();
  }

  Value MultiplicativeExpression() {
    Value obj = nullptr, obj2 = nullptr; TokenRef op = nullptr;
    obj = CastExpression();
    for (;;) {
      switch (ntk()) {
      case 157: case 186: case 187:
        break;
      default:
        jj_la1[166] = jj_gen;
        goto label_46;
      }
      switch (ntk()) {
      case 157:
        op = jj_consume_token(157);
        break;
      case 186:
        op = jj_consume_token(186);
        break;
      case 187:
        op = jj_consume_token(187);
        break;
      default:
        jj_la1[167] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
      obj2 = CastExpression();
        obj = computeBinaryValue(obj, op, obj2);
    }
    label_46:;
        return obj;
    std::unreachable();
  }

  Value CastExpression() {
    Value obj = nullptr;
    if (jj_2_52(2147483647)) {
      jj_consume_token(149);
      TypeName();
      jj_consume_token(150);
      switch (ntk()) {
      case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case SIZEOF: case ALIGNOF: case IDENTIFIER: case 149: case 157: case 158: case 161: case 162: case 188: case 189: case 190: case 191:
        obj = CastExpression();
        break;
      case 146:
        jj_consume_token(146);
        InitializerList();
        switch (ntk()) {
        case 153:
          jj_consume_token(153);
          break;
        default:
          jj_la1[168] = jj_gen;
        }
        jj_consume_token(147);
        break;
      default:
        jj_la1[169] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
    } else {
      switch (ntk()) {
      case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case SIZEOF: case ALIGNOF: case IDENTIFIER: case 149: case 157: case 158: case 161: case 162: case 188: case 189: case 190: case 191:
        obj = UnaryExpression();
        break;
      default:
        jj_la1[170] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
    }
        return obj;
    std::unreachable();
  }

  Value UnaryExpression() {
     Value obj = nullptr;
     TokenRef op = nullptr;
     DeclRef dec = nullptr;
    if (jj_2_54(3)) {
      obj = PostfixExpression();
    } else {
      switch (ntk()) {
      case 157: case 158:
        UnaryOperator();
        CastExpression();
        break;
      case 188:
        jj_consume_token(188);
        UnaryExpression();
        break;
      case 189:
        jj_consume_token(189);
        UnaryExpression();
        break;
      case 161:
        jj_consume_token(161);
        obj = CastExpression();
        break;
      case 162:
        op = jj_consume_token(162);
        obj = CastExpression();
                                      obj = computeUnaryValue(obj, op);
        break;
      case 190:
        op = jj_consume_token(190);
        obj = CastExpression();
                                      obj = computeUnaryValue(obj, op);
        break;
      case 191:
        op = jj_consume_token(191);
        obj = CastExpression();
                                      obj = computeUnaryValue(obj, op);
        break;
      case SIZEOF:
        jj_consume_token(SIZEOF);
        jj_consume_token(149);
        if (jj_2_53(1)) {
          dec = TypeName();
        } else {
          switch (ntk()) {
          case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL: case SIZEOF: case ALIGNOF: case IDENTIFIER: case 149: case 157: case 158: case 161: case 162: case 188: case 189: case 190: case 191:
            obj = UnaryExpression();
            break;
          default:
            jj_la1[171] = jj_gen;
            jj_consume_token(-1);
            throw ParseException();
          }
        }
        jj_consume_token(150);
                if (!obj.isNull() && obj.kind == Value::Kind::String) {
                    obj = Value::Long(static_cast<std::int64_t>(obj.str.size()) - 1); // will include "" plus \0
                }
                else if (dec != nullptr) {
                    // getDataType().clone(dtMgr).getLength(): measured as the archive measures it
                    obj = Value::Long(length(dec->getDataType()));
                }
                else if (!obj.isNull()) {
                   // TODO: try to look up the type of the identifier
                   // TODO: Throw error if identifier is not defined
                   //       may need to actually track declarations!
                }
        break;
      case ALIGNOF:
        jj_consume_token(ALIGNOF);
        jj_consume_token(149);
        dec = TypeName();
        jj_consume_token(150);

        break;
      default:
        jj_la1[172] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
    }
        return obj;
    std::unreachable();
  }

  void UnaryOperator() {
    switch (ntk()) {
    case 158:
      jj_consume_token(158);
      break;
    case 157:
      jj_consume_token(157);
      break;
    default:
      jj_la1[173] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
  }

  Value PostfixExpression() {
     Value obj = nullptr;
    obj = PrimaryExpression();
    for (;;) {
      switch (ntk()) {
      case 149: case 151: case 160: case 188: case 189: case 192:
        break;
      default:
        jj_la1[174] = jj_gen;
        goto label_47;
      }
      switch (ntk()) {
      case 151:
        jj_consume_token(151);
        Expression();
        jj_consume_token(152);
        break;
      case 149:
        jj_consume_token(149);
        if (jj_2_55(2147483647)) {
          ArgumentExpressionList();
        }
        jj_consume_token(150);
        break;
      case 160:
        jj_consume_token(160);
        jj_consume_token(IDENTIFIER);
        break;
      case 192:
        jj_consume_token(192);
        jj_consume_token(IDENTIFIER);
        break;
      case 188:
        jj_consume_token(188);
        break;
      case 189:
        jj_consume_token(189);
        break;
      default:
        jj_la1[175] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
    }
    label_47:;
        return obj;
    std::unreachable();
  }

  Value PrimaryExpression() {
    Value obj = nullptr;
    switch (ntk()) {
    case IDENTIFIER:
      obj = jj_consume_token(IDENTIFIER);
      break;
    case INTEGER_LITERAL: case FLOATING_POINT_LITERAL: case CHARACTER_LITERAL: case STRING_LITERAL:
      obj = Constant();
      break;
    case 149:
      jj_consume_token(149);
      obj = Expression();
      jj_consume_token(150);
      break;
    default:
      jj_la1[176] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
        return obj;
    std::unreachable();
  }

  void ArgumentExpressionList() {
    switch (ntk()) {
    case PRAGMA: case PRAGMA_FUNC:
      PragmaSpec();
      break;
    default:
      jj_la1[177] = jj_gen;
    }
    AssignmentExpression();
    for (;;) {
      switch (ntk()) {
      case 153:
        break;
      default:
        jj_la1[178] = jj_gen;
        goto label_48;
      }
      jj_consume_token(153);
      switch (ntk()) {
      case PRAGMA: case PRAGMA_FUNC:
        PragmaSpec();
        break;
      default:
        jj_la1[179] = jj_gen;
      }
      AssignmentExpression();
    }
    label_48:;
    switch (ntk()) {
    case PRAGMA: case PRAGMA_FUNC:
      PragmaSpec();
      break;
    default:
      jj_la1[180] = jj_gen;
    }
  }

  Value Constant() {
    TokenRef t;
    Value obj= nullptr;
    switch (ntk()) {
    case INTEGER_LITERAL:
      t = jj_consume_token(INTEGER_LITERAL);
          {
            jstring sval = jlang::to_lower(t->image);
            const auto chop = [&](std::size_t n) { sval.resize(sval.size() - n); };
            if (sval.ends_with(u"i8")) {
                chop(2);
            }
            else if (sval.ends_with(u"i16") || sval.ends_with(u"i32") || sval.ends_with(u"i64")) {
                chop(3);
            }
            else if (sval.ends_with(u"i128")) {
                chop(4);
            }

            if (sval.ends_with(u"ull")) {
                chop(3);
            }
            else if (sval.ends_with(u"ll") || sval.ends_with(u"ul")) {
                chop(2);
            }
            else if (sval.ends_with(u"l") || sval.ends_with(u"u")) {
                chop(1);
            }
            if (sval.starts_with(u"0x")) {
                obj = Value::Long(bigLong(jview(sval).substr(2), 16));
            }
            else if (sval.starts_with(u"0")) {
                obj = Value::Long(bigLong(sval, 8));
            }
            else {
                obj = Value::Long(bigLong(sval, 10));
            }
          }
      break;
    case FLOATING_POINT_LITERAL:
      t = jj_consume_token(FLOATING_POINT_LITERAL);
            {
              const auto d = jlang::parse_double(t->image);
              if (!d) throw_java(u"java.lang.NumberFormatException", u"For input string: \"" + t->image + u"\"");
              obj = Value::Double(*d);
            }
      break;
    case CHARACTER_LITERAL:
      t = jj_consume_token(CHARACTER_LITERAL);
            if (t->image.size() == 1) {
              obj = Value::Character(t->image[0]);
            } else if (t->image.size() == 4) {
              const std::int64_t cval = (static_cast<std::int64_t>(t->image[0]) << 24) + (static_cast<std::int64_t>(t->image[1]) << 16) +
                                        (static_cast<std::int64_t>(t->image[2]) << 8) + static_cast<std::int64_t>(t->image[3]);
              obj = Value::Long(cval);
            }
      break;
    case STRING_LITERAL:
      t = MultiLineString();
            obj = Value::String(t->image);
      break;
    default:
      jj_la1[181] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
        return obj;
    std::unreachable();
  }

